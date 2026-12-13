package upstreamauth

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (f *fakeAS) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func (h *harness) login(t *testing.T) {
	t.Helper()
	before := len(loginEvents(t, h.store))
	authURL, err := h.mgr.StartLogin(context.Background(), "p/notion")
	if err != nil {
		t.Fatal(err)
	}
	browse(t, authURL)
	waitFor(t, "login complete", func() bool {
		return h.mgr.PendingLogin("p/notion") == "" && len(loginEvents(t, h.store)) > before
	})
}

func (h *harness) handler(t *testing.T) sdkauth.OAuthHandler {
	t.Helper()
	oh, err := h.mgr.Handler("p/notion")
	if err != nil {
		t.Fatal(err)
	}
	return oh
}

func accessToken(t *testing.T, oh sdkauth.OAuthHandler) (string, error) {
	t.Helper()
	ts, err := oh.TokenSource(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tok, err := ts.Token()
	if err != nil {
		return "", err
	}
	return tok.AccessToken, nil
}

func (h *harness) storedToken(t *testing.T) string {
	t.Helper()
	creds, err := h.store.Load(context.Background(), "p/notion")
	if err != nil {
		t.Fatalf("stored login: %v", err)
	}
	return creds.Token.AccessToken
}

func (h *harness) call() error {
	u, _ := h.sup.Get("p/notion")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := u.CallTool(ctx, &mcp.CallToolParams{Name: "search"})
	return err
}

func rejections(evs []loginEvent) (out []loginEvent) {
	for _, e := range evs {
		if e.Event == "rejected" {
			out = append(out, e)
		}
	}
	return out
}

// a login must fare the same whether its handler was built at startup or left
// by the interactive login, so every scenario runs against both
func TestUnauthorizedIsHandledTheSameByBothHandlers(t *testing.T) {
	scenarios := map[string]struct {
		setup  func(as *fakeAS) // before the login
		breaks func(as *fakeAS)
		// reason of the rejection; empty when the login must survive
		reason []string
		// bounds on the refresh requests; a refused one is sent twice while
		// x/oauth2 detects the auth style
		minRefresh, maxRefresh int
	}{
		"access token forgotten": {
			breaks:     func(as *fakeAS) { clear(as.access) },
			minRefresh: 1, maxRefresh: 1,
		},
		"grant revoked": {
			breaks:     func(as *fakeAS) { as.revoked = true },
			reason:     []string{"upstream answered 401", "refresh refused: HTTP 400", "invalid_grant"},
			minRefresh: 1, maxRefresh: 2,
		},
		"no refresh token": {
			setup:  func(as *fakeAS) { as.noRefreshToken = true },
			breaks: func(as *fakeAS) { clear(as.access) },
			reason: []string{"upstream answered 401", "refresh token is not set"},
		},
		"refreshed token refused": {
			breaks:     func(as *fakeAS) { as.refuse = `"method"` },
			reason:     []string{"upstream answered 401 to a freshly refreshed token"},
			minRefresh: 1, maxRefresh: 1,
		},
		// the session opens without a valid token, so connecting proves nothing;
		// a ping may be answered between the refresh and the retry
		"refreshed token refused for tools only": {
			breaks:     func(as *fakeAS) { as.refuse = `"tools/` },
			reason:     []string{"upstream answered 401 to a freshly refreshed token"},
			minRefresh: 1, maxRefresh: 3,
		},
		"more scopes demanded": {
			breaks: func(as *fakeAS) { as.scopeChallenge = true },
			reason: []string{"403 insufficient_scope"},
		},
	}
	for name, sc := range scenarios {
		for _, startup := range []bool{true, false} {
			kind := "post-login"
			if startup {
				kind = "startup"
			}
			t.Run(name+"/"+kind, func(t *testing.T) {
				as := newFakeAS(t)
				if sc.setup != nil {
					sc.setup(as)
				}
				path := t.TempDir() + "/state.db"
				h := newHarness(t, as, path)
				h.login(t)
				if startup {
					h = newHarness(t, as, path)
				}
				h.sup.Start(context.Background())
				defer h.sup.Stop()
				waitFor(t, "ready", func() bool { return h.state() == "ready" })
				before := h.storedToken(t)

				as.set(func() { sc.breaks(as) })
				err := h.call()

				if len(sc.reason) == 0 {
					if err != nil {
						t.Errorf("call: %v", err)
					}
					if st := h.sup.Statuses()[0]; st.State != "ready" || st.Restarts != 0 {
						t.Errorf("session was disturbed: %+v", st)
					}
					if h.storedToken(t) == before {
						t.Error("renewed token was not stored")
					}
					if r := rejections(loginEvents(t, h.store)); len(r) != 0 {
						t.Errorf("unexpected rejection: %+v", r)
					}
				} else {
					requireParked(t, h)
					waitFor(t, "rejection", func() bool { return len(rejections(loginEvents(t, h.store))) > 0 })
					r := rejections(loginEvents(t, h.store))
					if len(r) != 1 {
						t.Fatalf("want one rejection, got %+v", r)
					}
					for _, want := range sc.reason {
						if !strings.Contains(r[0].Reason, want) {
							t.Errorf("reason %q lacks %q", r[0].Reason, want)
						}
					}
				}
				if n := as.refreshCount(); n < sc.minRefresh || n > sc.maxRefresh {
					t.Errorf("%d refresh requests, want %d to %d", n, sc.minRefresh, sc.maxRefresh)
				}
			})
		}
	}
}

func TestUnauthorizedWhileTokenEndpointDownKeepsLogin(t *testing.T) {
	for _, startup := range []bool{true, false} {
		kind := "post-login"
		if startup {
			kind = "startup"
		}
		t.Run(kind, func(t *testing.T) {
			as := newFakeAS(t)
			path := t.TempDir() + "/state.db"
			h := newHarness(t, as, path)
			h.login(t)
			if startup {
				h = newHarness(t, as, path)
			}
			h.sup.Start(context.Background())
			defer h.sup.Stop()
			waitFor(t, "ready", func() bool { return h.state() == "ready" })
			before := h.storedToken(t)
			as.set(func() { clear(as.access); as.tokenStatus = 503 })
			if err := h.call(); err == nil {
				t.Error("call succeeded without a valid token")
			}
			h.sup.Reconnect("p/notion")
			waitFor(t, "reconnects", func() bool { return h.sup.Statuses()[0].Restarts >= 2 })
			if h.state() == "needs_login" || h.storedToken(t) != before {
				t.Errorf("login given up while the token endpoint was down: %s", h.state())
			}
			as.set(func() { as.tokenStatus = 0 })
			waitFor(t, "recovery", func() bool { return h.call() == nil })
			if r := rejections(loginEvents(t, h.store)); len(r) != 0 {
				t.Errorf("unexpected rejection: %+v", r)
			}
		})
	}
}

// a renewed token that worked is an ordinary token again
func TestAcceptedRenewalCanBeRenewedAgain(t *testing.T) {
	as := newFakeAS(t)
	h := newHarness(t, as, t.TempDir()+"/state.db")
	h.login(t)
	h.sup.Start(context.Background())
	defer h.sup.Stop()
	for i := range 3 {
		as.set(func() { clear(as.access) })
		if err := h.call(); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if n := as.refreshCount(); n != 3 {
		t.Errorf("%d refreshes, want 3", n)
	}
}

func TestConcurrentUnauthorizedRefreshOnce(t *testing.T) {
	as := newFakeAS(t)
	h := newHarness(t, as, t.TempDir()+"/state.db")
	h.login(t)
	oh := h.handler(t)
	stale, err := accessToken(t, oh)
	if err != nil {
		t.Fatal(err)
	}
	as.set(func() { clear(as.access) })

	// every request is refused before any of them may renew
	const calls = 20
	reqs, resps := make([]*http.Request, calls), make([]*http.Response, calls)
	for i := range calls {
		reqs[i], _ = http.NewRequest(http.MethodPost, as.srv.URL+"/mcp", strings.NewReader("{}"))
		reqs[i].Header.Set("Authorization", "Bearer "+stale)
		if resps[i], err = http.DefaultClient.Do(reqs[i]); err != nil || resps[i].StatusCode != 401 {
			t.Fatalf("setup: %v %v", resps[i], err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i := range calls {
		wg.Go(func() {
			if err := oh.Authorize(ctx, reqs[i], resps[i]); err != nil {
				t.Errorf("authorize: %v", err)
			}
		})
	}
	wg.Wait()
	if n := as.refreshCount(); n != 1 {
		t.Errorf("%d refreshes, want 1", n)
	}
	if tok, err := accessToken(t, oh); err != nil || tok == stale || tok != h.storedToken(t) {
		t.Errorf("token not renewed and stored: %v", err)
	}
}

func TestOldSessionCannotTouchNewerLogin(t *testing.T) {
	cases := map[string]struct {
		oldRefreshWorks bool
	}{
		"refused":      {false},
		"late refresh": {true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			as := newFakeAS(t)
			as.tokenTTL = 2 * time.Second // within the expiry margin, so every use refreshes
			h := newHarness(t, as, t.TempDir()+"/state.db")
			h.login(t)
			old := h.handler(t)
			as.set(func() {
				as.tokenTTL = time.Hour
				if !tc.oldRefreshWorks {
					clear(as.refresh)
				}
			})
			h.login(t)
			current := h.storedToken(t)

			if _, err := accessToken(t, old); (err == nil) != tc.oldRefreshWorks {
				t.Fatalf("old session's refresh: %v", err)
			}
			if got := h.storedToken(t); got != current {
				t.Error("old session replaced the newer login's stored token")
			}
			if tok, err := accessToken(t, h.handler(t)); err != nil || tok != current {
				t.Errorf("newer login is not in use any more: %v", err)
			}
			if r := rejections(loginEvents(t, h.store)); len(r) != 0 {
				t.Errorf("rejection recorded against the newer login: %+v", r)
			}
		})
	}
}

func TestFailedSaveIsRetried(t *testing.T) {
	as := newFakeAS(t)
	as.tokenTTL = 2 * time.Second
	path := t.TempDir() + "/state.db"
	h := newHarness(t, as, path)
	h.login(t)
	oh := h.handler(t)
	as.set(func() { as.tokenTTL = time.Hour })

	rename := func(from, to string) {
		if _, err := h.store.db.Exec("ALTER TABLE " + from + " RENAME TO " + to); err != nil {
			t.Fatal(err)
		}
	}
	rename("upstream_oauth", "away")
	renewed, err := accessToken(t, oh)
	if err != nil {
		t.Fatalf("a failed write must not fail the request: %v", err)
	}
	rename("away", "upstream_oauth")
	if h.storedToken(t) == renewed {
		t.Fatal("setup: the first write did not fail")
	}
	if tok, err := accessToken(t, oh); err != nil || tok != renewed {
		t.Fatalf("next use: %v", err)
	}
	h.store.Close()

	h2 := newHarness(t, as, path)
	if got := h2.storedToken(t); got != renewed {
		t.Error("the renewed token was not saved on the next use")
	}
	if tok, err := accessToken(t, h2.handler(t)); err != nil || tok != renewed {
		t.Errorf("after reopen: %v", err)
	}
}

// a gateway restarting with a token the upstream has forgotten must come up
func TestForgottenTokenAtStartupIsRenewed(t *testing.T) {
	as := newFakeAS(t)
	path := t.TempDir() + "/state.db"
	h := newHarness(t, as, path)
	h.login(t)
	before := h.storedToken(t)
	as.set(func() { clear(as.access) })

	h = newHarness(t, as, path)
	h.sup.Start(context.Background())
	defer h.sup.Stop()
	if st := h.sup.Statuses()[0]; st.State != "ready" || st.Restarts != 0 {
		t.Fatalf("after restart: %+v", st)
	}
	if n := as.refreshCount(); n != 1 || h.storedToken(t) == before {
		t.Errorf("want one stored renewal, got %d refreshes", n)
	}
	if r := rejections(loginEvents(t, h.store)); len(r) != 0 {
		t.Errorf("unexpected rejection: %+v", r)
	}
}
