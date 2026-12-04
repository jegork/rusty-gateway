package upstreamauth

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"
)

// seed stores credentials whose access token has already expired, as after a
// gateway restart, so the first connect has to refresh.
func seed(t *testing.T, path, tokenURL, clientID, refreshToken string) {
	t.Helper()
	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	err = st.Save(context.Background(), "p/notion", &Credentials{
		ClientID: clientID, AuthURL: strings.TrimSuffix(tokenURL, "/token") + "/authorize", TokenURL: tokenURL,
		Token: &oauth2.Token{AccessToken: "stale", RefreshToken: refreshToken, TokenType: "Bearer", Expiry: time.Now().Add(-time.Hour)},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fakeAS) clientCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.clients
}

func (f *fakeAS) refreshCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.refreshN
}

// requireParked checks the upstream reached needs_login, dropped its
// credentials, and stopped retrying the dead ones.
func requireParked(t *testing.T, h *harness) {
	t.Helper()
	waitFor(t, "needs_login", func() bool { return h.state() == "needs_login" })
	if _, err := h.store.Load(context.Background(), "p/notion"); err != errNotFound {
		t.Errorf("dead credentials should be deleted, got %v", err)
	}
	before, refreshes := h.sup.Statuses()[0], h.as.refreshCount()
	time.Sleep(300 * time.Millisecond)
	after := h.sup.Statuses()[0]
	if after.State != "needs_login" || after.Restarts != before.Restarts || h.as.refreshCount() != refreshes {
		t.Errorf("upstream keeps looping after needs_login: before %+v after %+v, refreshes %d -> %d",
			before, after, refreshes, h.as.refreshCount())
	}
}

func TestDeadClientNeedsLoginAndReregisters(t *testing.T) {
	for _, code := range []string{"invalid_client", "unauthorized_client"} {
		t.Run(code, func(t *testing.T) {
			as := newFakeAS(t)
			as.refreshErr = code
			path := t.TempDir() + "/state.db"
			seed(t, path, as.srv.URL+"/token", "dead-client", "rt")
			h := newHarness(t, as, path)
			h.sup.Start(context.Background())
			defer h.sup.Stop()
			requireParked(t, h)

			// the old client id is gone on the server, so the next login must
			// register a new one rather than reuse it
			as.mu.Lock()
			as.refreshErr = ""
			as.mu.Unlock()
			authURL, err := h.mgr.StartLogin(context.Background(), "p/notion")
			if err != nil {
				t.Fatal(err)
			}
			browse(t, authURL)
			waitFor(t, "ready after re-login", func() bool { return h.state() == "ready" })
			creds, err := h.store.Load(context.Background(), "p/notion")
			if err != nil {
				t.Fatal(err)
			}
			if creds.ClientID != "dcr-client-1" || as.clientCount() != 1 {
				t.Errorf("re-login reused the dead client: id %q, registrations %d", creds.ClientID, as.clientCount())
			}
		})
	}
}

func TestExpiredTokenWithoutRefreshTokenNeedsLogin(t *testing.T) {
	as := newFakeAS(t)
	path := t.TempDir() + "/state.db"
	seed(t, path, as.srv.URL+"/token", "dcr-client", "")
	h := newHarness(t, as, path)
	h.sup.Start(context.Background())
	defer h.sup.Stop()
	requireParked(t, h)
}

func TestStaticClientRejectedNeedsLoginWithoutRegistering(t *testing.T) {
	as := newFakeAS(t)
	as.refreshErr = "invalid_client"
	path := t.TempDir() + "/state.db"
	seed(t, path, as.srv.URL+"/token", "static-client", "rt")
	var sb strings.Builder
	var mu sync.Mutex
	h := newHarnessFor(t, as, path, Upstream{Preregistered: &oauthex.ClientCredentials{ClientID: "static-client"}}, lockedWriter{&sb, &mu})
	h.sup.Start(context.Background())
	defer h.sup.Stop()
	requireParked(t, h)
	mu.Lock()
	logged := sb.String()
	mu.Unlock()
	if !strings.Contains(logged, "oauth_client_id") {
		t.Errorf("log should point at the configured client id:\n%s", logged)
	}

	as.mu.Lock()
	as.refreshErr = ""
	as.mu.Unlock()
	authURL, err := h.mgr.StartLogin(context.Background(), "p/notion")
	if err != nil {
		t.Fatal(err)
	}
	browse(t, authURL)
	waitFor(t, "ready after re-login", func() bool { return h.state() == "ready" })
	if n := as.clientCount(); n != 0 {
		t.Errorf("a configured client must never be replaced by registration, got %d registrations", n)
	}
}

// a token endpoint that is down says nothing about the credentials, so they
// must survive and the upstream keep retrying
func TestTokenEndpointDownKeepsCredentials(t *testing.T) {
	closed := httptest.NewServer(nil)
	closed.Close()
	cases := map[string]func(as *fakeAS) string{
		"503": func(as *fakeAS) string {
			as.tokenStatus = 503
			return as.srv.URL + "/token"
		},
		"500": func(as *fakeAS) string {
			as.tokenStatus = 500
			return as.srv.URL + "/token"
		},
		"unreachable": func(*fakeAS) string { return closed.URL + "/token" },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			as := newFakeAS(t)
			path := t.TempDir() + "/state.db"
			seed(t, path, setup(as), "dcr-client", "rt")
			h := newHarness(t, as, path)
			h.sup.Start(context.Background())
			defer h.sup.Stop()
			waitFor(t, "several retries", func() bool { return h.sup.Statuses()[0].Restarts >= 3 })
			st := h.sup.Statuses()[0]
			if st.State != "starting" || strings.Contains(st.Error, ErrLoginRequired.Error()) {
				t.Errorf("an unreachable token endpoint must not ask for a login: %+v", st)
			}
			if _, err := h.store.Load(context.Background(), "p/notion"); err != nil {
				t.Errorf("credentials dropped while the token endpoint was down: %v", err)
			}
		})
	}
}
