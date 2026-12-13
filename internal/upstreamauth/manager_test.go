package upstreamauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jegork/rusty-gateway/internal/supervisor"
)

// fakeAS is a minimal authorization server plus an OAuth-protected MCP
// endpoint: DCR, PKCE-less code grant, refresh, and revocation on demand.
type fakeAS struct {
	srv *httptest.Server
	mu  sync.Mutex

	codes    map[string]bool
	access   map[string]time.Time
	refresh  map[string]bool
	revoked  bool
	tokenTTL time.Duration
	clients  int
	refreshN int
	// gate, when set, mimics cloudflare access: server-to-server requests
	// without these headers are redirected to a login page
	gate map[string]string
	// refreshErr, when set, is the oauth error code every refresh gets
	refreshErr string
	// tokenStatus, when set, makes the token endpoint answer with this bare status
	tokenStatus int
	// noRefreshToken makes the token endpoint issue access tokens only
	noRefreshToken bool
	// refuse, when set, makes /mcp answer 401 to any request whose body contains it
	refuse string
	// scopeChallenge makes /mcp answer 403 insufficient_scope to authorized requests
	scopeChallenge bool
	// holdRegister, when set, stalls client registration until it is closed
	holdRegister chan struct{}
	// registerErr makes client registration fail
	registerErr bool
}

func newFakeAS(t *testing.T) *fakeAS {
	t.Helper()
	f := &fakeAS{codes: map[string]bool{}, access: map[string]time.Time{}, refresh: map[string]bool{}, tokenTTL: time.Hour}
	mcpSrv := mcp.NewServer(&mcp.Implementation{Name: "notion-ish", Version: "0"}, nil)
	mcpSrv.AddTool(&mcp.Tool{Name: "search", InputSchema: json.RawMessage(`{"type":"object"}`)},
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "found"}}}, nil
		})
	mcpH := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpSrv }, &mcp.StreamableHTTPOptions{Stateless: true})

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"resource": f.srv.URL + "/mcp", "authorization_servers": []string{f.srv.URL}, "scopes_supported": []string{"default"}})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/authorize", "token_endpoint": f.srv.URL + "/token",
			"registration_endpoint": f.srv.URL + "/register", "response_types_supported": []string{"code"},
			"grant_types_supported": []string{"authorization_code", "refresh_token"}, "code_challenge_methods_supported": []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"none"}, "scopes_supported": []string{"default", "offline_access"},
			"authorization_response_iss_parameter_supported": true,
		})
	})
	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.clients++
		id := fmt.Sprintf("dcr-client-%d", f.clients)
		hold, fail := f.holdRegister, f.registerErr
		f.mu.Unlock()
		if hold != nil {
			<-hold
		}
		if fail {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		var md map[string]any
		json.NewDecoder(r.Body).Decode(&md)
		md["client_id"] = id
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(md)
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		// the "user" approves instantly
		code := rnd()
		f.mu.Lock()
		f.codes[code] = true
		f.mu.Unlock()
		q := r.URL.Query()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state"))+"&iss="+url.QueryEscape(f.srv.URL), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.tokenStatus != 0 {
			http.Error(w, "down", f.tokenStatus)
			return
		}
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			if !f.codes[r.Form.Get("code")] {
				oauthError(w, "invalid_grant")
				return
			}
			delete(f.codes, r.Form.Get("code"))
		case "refresh_token":
			f.refreshN++
			if f.refreshErr != "" {
				oauthError(w, f.refreshErr)
				return
			}
			if f.revoked || !f.refresh[r.Form.Get("refresh_token")] {
				oauthError(w, "invalid_grant")
				return
			}
			delete(f.refresh, r.Form.Get("refresh_token"))
		default:
			oauthError(w, "unsupported_grant_type")
			return
		}
		at, rt := rnd(), rnd()
		f.access[at] = time.Now().Add(f.tokenTTL)
		f.refresh[rt] = true
		w.Header().Set("Content-Type", "application/json")
		res := map[string]any{"access_token": at, "refresh_token": rt, "token_type": "Bearer", "expires_in": int(f.tokenTTL.Seconds())}
		if f.noRefreshToken {
			delete(res, "refresh_token")
		}
		json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		f.mu.Lock()
		exp, ok := f.access[tok]
		ok = ok && !f.revoked && time.Now().Before(exp)
		refuse, scopeChallenge := f.refuse, f.scopeChallenge
		f.mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		ok = ok && (refuse == "" || !bytes.Contains(body, []byte(refuse)))
		if ok && scopeChallenge {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="admin", resource_metadata="`+f.srv.URL+`/.well-known/oauth-protected-resource/mcp"`)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+f.srv.URL+`/.well-known/oauth-protected-resource/mcp"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mcpH.ServeHTTP(w, r)
	})
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// /authorize is opened by the user's browser, which holds an access session
		if r.URL.Path != "/authorize" {
			for k, v := range f.gate {
				if r.Header.Get(k) != v {
					http.Redirect(w, r, "https://team.cloudflareaccess.com/cdn-cgi/access/login", http.StatusFound)
					return
				}
			}
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func oauthError(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(400)
	w.Write([]byte(`{"error":"` + code + `"}`))
}

func rnd() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

type harness struct {
	as    *fakeAS
	store *Store
	mgr   *Manager
	gw    *httptest.Server // hosts callback + client metadata
	sup   *supervisor.Supervisor
}

func newHarness(t *testing.T, as *fakeAS, storePath string) *harness {
	t.Helper()
	return newHarnessWithHeaders(t, as, storePath, nil)
}

func newHarnessWithHeaders(t *testing.T, as *fakeAS, storePath string, headers map[string]string) *harness {
	t.Helper()
	return newHarnessFor(t, as, storePath, Upstream{Headers: headers}, nil)
}

// newHarnessFor builds a harness for up, whose ID and URL are filled in; logs
// go to logOut when it is not nil.
func newHarnessFor(t *testing.T, as *fakeAS, storePath string, up Upstream, logOut io.Writer) *harness {
	t.Helper()
	up.ID, up.URL = "p/notion", as.srv.URL+"/mcp"
	headers := up.Headers
	if logOut == nil {
		logOut = os.Stderr
	}
	log := slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{Level: slog.LevelWarn}))
	store, err := OpenStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	h := &harness{as: as, store: store}

	// the manager needs its public url before it exists; use a mux that we fill in after
	mux := http.NewServeMux()
	h.gw = httptest.NewServer(mux)
	t.Cleanup(h.gw.Close)
	h.mgr, err = New(h.gw.URL, store, []Upstream{up}, log)
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("GET "+CallbackPath, h.mgr.CallbackHandler())
	mux.Handle("GET "+ClientMetadataPath, h.mgr.ClientMetadataHandler())

	h.sup = supervisor.New([]supervisor.Spec{{ID: "p/notion", URL: as.srv.URL + "/mcp", Headers: headers, OAuth: true}}, supervisor.Options{
		PingInterval: 100 * time.Millisecond, StartTimeout: 5 * time.Second, BackoffMin: 20 * time.Millisecond,
		BackoffMax: 50 * time.Millisecond, StableAfter: time.Hour, MaxFailures: 3, OAuth: h.mgr, Logger: log,
	})
	h.mgr.OnInvalidate = h.sup.Reconnect
	h.mgr.OnLogin = h.sup.Reconnect
	return h
}

func (h *harness) state() string { return h.sup.Statuses()[0].State }

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// browse follows the authorization url like a browser would, ending at the gateway callback
func browse(t *testing.T, authURL string) {
	t.Helper()
	res, err := http.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("callback status %d", res.StatusCode)
	}
}

func TestLoginThenConnectThenRestartWithoutLogin(t *testing.T) {
	as := newFakeAS(t)
	path := t.TempDir() + "/state.db"
	h := newHarness(t, as, path)

	// Start must return with the upstream parked in needs_login, not block on a human
	done := make(chan struct{})
	go func() { h.sup.Start(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("supervisor Start blocked on an upstream that needs login")
	}
	if h.state() != "needs_login" {
		t.Fatalf("state after start: %s", h.state())
	}
	if _, err := h.mgr.Handler("p/notion"); err != ErrLoginRequired {
		t.Fatalf("handler before login: %v", err)
	}

	authURL, err := h.mgr.StartLogin(context.Background(), "p/notion")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(authURL, as.srv.URL+"/authorize") {
		t.Fatalf("unexpected auth url %s", authURL)
	}
	if again, err := h.mgr.StartLogin(context.Background(), "p/notion"); err != nil || again != authURL {
		t.Errorf("second click should join the pending login: %v", err)
	}
	browse(t, authURL)
	waitFor(t, "ready", func() bool { return h.state() == "ready" })
	u, _ := h.sup.Get("p/notion")
	res, err := u.CallTool(context.Background(), &mcp.CallToolParams{Name: "search"})
	if err != nil || res.Content[0].(*mcp.TextContent).Text != "found" {
		t.Fatalf("call: %v", err)
	}
	if as.clients != 1 {
		t.Errorf("expected one dcr registration, got %d", as.clients)
	}
	h.sup.Stop()

	// a fresh process with the same store must come up without a browser
	h2 := newHarness(t, as, path)
	h2.sup.Start(context.Background())
	defer h2.sup.Stop()
	if h2.state() != "ready" {
		t.Fatalf("after restart: %s (%s)", h2.state(), h2.sup.Statuses()[0].Error)
	}
	if as.clients != 1 {
		t.Errorf("restart re-registered the client: %d", as.clients)
	}
}

func TestRefreshPersistsAndRevocationNeedsLogin(t *testing.T) {
	as := newFakeAS(t)
	as.tokenTTL = 2 * time.Second // oauth2 refreshes when within 10s of expiry, so every call refreshes
	path := t.TempDir() + "/state.db"
	h := newHarness(t, as, path)
	h.sup.Start(context.Background())
	authURL, err := h.mgr.StartLogin(context.Background(), "p/notion")
	if err != nil {
		t.Fatal(err)
	}
	browse(t, authURL)
	waitFor(t, "ready", func() bool { return h.state() == "ready" })
	defer h.sup.Stop()

	u, _ := h.sup.Get("p/notion")
	before, _ := h.store.Load(context.Background(), "p/notion")
	if _, err := u.CallTool(context.Background(), &mcp.CallToolParams{Name: "search"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "refresh persisted", func() bool {
		after, _ := h.store.Load(context.Background(), "p/notion")
		return after != nil && after.Token.AccessToken != before.Token.AccessToken
	})
	if as.refreshN == 0 {
		t.Fatal("no refresh happened")
	}

	as.mu.Lock()
	as.revoked = true
	as.mu.Unlock()
	u.CallTool(context.Background(), &mcp.CallToolParams{Name: "search"})
	waitFor(t, "needs_login after revocation", func() bool { return h.state() == "needs_login" })
	if _, err := h.store.Load(context.Background(), "p/notion"); err != errNotFound {
		t.Errorf("revoked credentials should be deleted, got %v", err)
	}
}

func TestCallbackRejectsUnknownState(t *testing.T) {
	as := newFakeAS(t)
	h := newHarness(t, as, t.TempDir()+"/state.db")
	res, err := http.Get(h.gw.URL + CallbackPath + "?code=x&state=nope")
	if err != nil || res.StatusCode != 400 {
		t.Fatalf("unknown state: %v %d", err, res.StatusCode)
	}
	res, _ = http.Get(h.gw.URL + ClientMetadataPath)
	var doc map[string]any
	json.NewDecoder(res.Body).Decode(&doc)
	if doc["client_id"] != h.gw.URL+ClientMetadataPath || doc["token_endpoint_auth_method"] != "none" {
		t.Errorf("client metadata: %v", doc)
	}
	_ = sdkauth.ErrInvalidToken
}

func TestAutoLoginLogsURLAndCompletes(t *testing.T) {
	as := newFakeAS(t)
	h := newHarness(t, as, t.TempDir()+"/state.db")
	var sb strings.Builder
	var mu sync.Mutex
	h.mgr.log = slog.New(slog.NewTextHandler(lockedWriter{&sb, &mu}, nil))
	h.sup.Start(context.Background())
	defer h.sup.Stop()

	h.mgr.AutoLogin(context.Background())
	var authURL string
	waitFor(t, "url in log", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, line := range strings.Split(sb.String(), "\n") {
			if i := strings.Index(line, "url="); i >= 0 && strings.Contains(line, "open this url") {
				authURL = strings.Trim(strings.Fields(line[i+4:])[0], `"`)
				return true
			}
		}
		return false
	})
	browse(t, authURL)
	waitFor(t, "ready", func() bool { return h.state() == "ready" })
}

type lockedWriter struct {
	w  *strings.Builder
	mu *sync.Mutex
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func TestReloginReplacesCredentialsAndReconnects(t *testing.T) {
	as := newFakeAS(t)
	h := newHarness(t, as, t.TempDir()+"/state.db")
	h.sup.Start(context.Background())
	defer h.sup.Stop()
	authURL, err := h.mgr.StartLogin(context.Background(), "p/notion")
	if err != nil {
		t.Fatal(err)
	}
	browse(t, authURL)
	waitFor(t, "ready", func() bool { return h.state() == "ready" })
	before, _ := h.store.Load(context.Background(), "p/notion")

	// second login while credentials exist: must not panic, must swap tokens,
	// must reconnect so the session uses them
	authURL, err = h.mgr.StartLogin(context.Background(), "p/notion")
	if err != nil {
		t.Fatalf("re-login refused: %v", err)
	}
	browse(t, authURL)
	waitFor(t, "new credentials stored", func() bool {
		after, _ := h.store.Load(context.Background(), "p/notion")
		return after != nil && after.Token.AccessToken != before.Token.AccessToken
	})
	waitFor(t, "reconnected and ready", func() bool {
		st := h.sup.Statuses()[0]
		return st.State == "ready" && st.Restarts >= 1
	})
	u, _ := h.sup.Get("p/notion")
	if _, err := u.CallTool(context.Background(), &mcp.CallToolParams{Name: "search"}); err != nil {
		t.Fatalf("call after re-login: %v", err)
	}
}

func TestLoginAndRefreshThroughAccessGate(t *testing.T) {
	as := newFakeAS(t)
	as.tokenTTL = 2 * time.Second
	headers := map[string]string{"CF-Access-Client-Id": "id.access", "CF-Access-Client-Secret": "s3cret"}
	as.gate = headers
	h := newHarnessWithHeaders(t, as, t.TempDir()+"/state.db", headers)
	h.sup.Start(context.Background())
	defer h.sup.Stop()

	authURL, err := h.mgr.StartLogin(context.Background(), "p/notion")
	if err != nil {
		t.Fatalf("login behind gate: %v", err)
	}
	browse(t, authURL)
	waitFor(t, "ready", func() bool { return h.state() == "ready" })
	u, _ := h.sup.Get("p/notion")
	if _, err := u.CallTool(context.Background(), &mcp.CallToolParams{Name: "search"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "refresh through gate", func() bool {
		as.mu.Lock()
		defer as.mu.Unlock()
		return as.refreshN > 0
	})
	if st := h.state(); st != "ready" {
		t.Fatalf("refresh through gate dropped the session: %s", st)
	}
}

func TestUpstreamHeadersStayOnUpstreamOrigin(t *testing.T) {
	seen := map[string]string{}
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.Host+r.URL.Path] = r.Header.Get("CF-Access-Client-Secret")
		mu.Unlock()
	}))
	defer srv.Close()
	srvURL, _ := url.Parse(srv.URL)
	upstream := "http://" + srvURL.Host + "/mcp"
	c := upstreamClient(&http.Client{}, Upstream{URL: upstream, Headers: map[string]string{"CF-Access-Client-Secret": "s3cret"}})

	port := srvURL.Port()
	cases := []struct {
		url  string
		want string
	}{
		{upstream, "s3cret"},
		{"http://" + srvURL.Host + "/token", "s3cret"},
		// a third-party authorization server must never see the service token
		{"http://localhost:" + port + "/token", ""},
	}
	for _, tc := range cases {
		res, err := c.Get(tc.url)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		u, _ := url.Parse(tc.url)
		mu.Lock()
		got := seen[u.Host+u.Path]
		mu.Unlock()
		if got != tc.want {
			t.Errorf("%s: header %q, want %q", tc.url, got, tc.want)
		}
	}
}
