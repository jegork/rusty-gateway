package upstreamauth

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/oauth2"
)

type loginEvent struct {
	Time                    int64
	Upstream, Event, Reason string
}

func loginEvents(t *testing.T, st *Store) []loginEvent {
	t.Helper()
	rows, err := st.db.Query("SELECT time, upstream, event, reason FROM upstream_login_events ORDER BY rowid")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []loginEvent
	for rows.Next() {
		var e loginEvent
		if err := rows.Scan(&e.Time, &e.Upstream, &e.Event, &e.Reason); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func requireOneRejection(t *testing.T, st *Store) loginEvent {
	t.Helper()
	var evs []loginEvent
	waitFor(t, "login event", func() bool { evs = loginEvents(t, st); return len(evs) > 0 })
	if len(evs) != 1 || evs[0].Upstream != "p/notion" || evs[0].Event != "rejected" {
		t.Fatalf("want one rejection of p/notion, got %+v", evs)
	}
	if age := time.Since(time.UnixMilli(evs[0].Time)); age < 0 || age > time.Minute {
		t.Errorf("event time is %s old", age)
	}
	return evs[0]
}

func requireNoSecrets(t *testing.T, text string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Errorf("%q leaked into:\n%s", s, text)
		}
	}
}

// tokenServer answers every token request with the given response.
func tokenServer(t *testing.T, status int, contentType, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/token"
}

func TestRefusedRefreshIsRecordedWithReason(t *testing.T) {
	long := strings.Repeat("ж", 5000)
	cases := map[string]struct {
		status       int
		contentType  string
		body         string
		refreshToken string
		want         []string
	}{
		"invalid_grant": {400, "application/json", `{"error":"invalid_grant","error_description":"Token has been revoked"}`,
			"rt-secret", []string{"HTTP 400", "invalid_grant", "Token has been revoked"}},
		"description echoes the tokens": {400, "application/json", `{"error":"invalid_grant","error_description":"rt-secret and stale and cs-secret unknown"}`,
			"rt-secret", []string{"HTTP 400", "invalid_grant", "unknown"}},
		"huge description": {400, "application/json", `{"error":"invalid_grant","error_description":"` + long + `"}`,
			"rt-secret", []string{"HTTP 400", "invalid_grant"}},
		"400 without error code": {400, "application/json", `{"message":"body-secret"}`, "rt-secret", []string{"HTTP 400", "no OAuth error code"}},
		"401 without error code": {401, "text/html", `<p>body-secret</p>`, "rt-secret", []string{"HTTP 401", "no OAuth error code"}},
		"no refresh token":       {500, "text/plain", "unused", "", []string{"token expired and refresh token is not set"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			as := newFakeAS(t)
			path := t.TempDir() + "/state.db"
			seed(t, path, tokenServer(t, tc.status, tc.contentType, tc.body), "dcr-client", tc.refreshToken)
			st, err := OpenStore(path)
			if err != nil {
				t.Fatal(err)
			}
			creds, err := st.Load(context.Background(), "p/notion")
			if err != nil {
				t.Fatal(err)
			}
			creds.ClientSecret = "cs-secret"
			if err := st.Save(context.Background(), "p/notion", creds); err != nil {
				t.Fatal(err)
			}
			st.Close()

			var sb strings.Builder
			var mu sync.Mutex
			h := newHarnessFor(t, as, path, Upstream{}, lockedWriter{&sb, &mu})
			h.sup.Start(context.Background())
			defer h.sup.Stop()
			requireParked(t, h)

			ev := requireOneRejection(t, h.store)
			mu.Lock()
			logged := sb.String()
			mu.Unlock()
			var line string
			for _, l := range strings.Split(logged, "\n") {
				if strings.Contains(l, "upstream credentials rejected") {
					line = l
				}
			}
			for _, want := range tc.want {
				if !strings.Contains(ev.Reason, want) {
					t.Errorf("stored reason %q lacks %q", ev.Reason, want)
				}
				if !strings.Contains(line, want) {
					t.Errorf("rejection log line %q lacks %q", line, want)
				}
			}
			if len(ev.Reason) > 300 || !utf8.ValidString(ev.Reason) {
				t.Errorf("reason is %d bytes, valid utf-8 %t", len(ev.Reason), utf8.ValidString(ev.Reason))
			}
			requireNoSecrets(t, ev.Reason+logged, "rt-secret", "stale", "cs-secret", "body-secret")
		})
	}
}

func TestDemandedAuthorizationIsRecordedWithReason(t *testing.T) {
	as := newFakeAS(t)
	path := t.TempDir() + "/state.db"
	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	// unexpired here, unknown to the server: it is sent and answered with a
	// 401, and the refresh token is tried before the login is given up
	err = st.Save(context.Background(), "p/notion", &Credentials{
		ClientID: "dcr-client", AuthURL: as.srv.URL + "/authorize", TokenURL: as.srv.URL + "/token",
		Token: &oauth2.Token{AccessToken: "at-secret", RefreshToken: "rt-secret", TokenType: "Bearer", Expiry: time.Now().Add(time.Hour)},
	})
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	var sb strings.Builder
	var mu sync.Mutex
	h := newHarnessFor(t, as, path, Upstream{}, lockedWriter{&sb, &mu})
	h.sup.Start(context.Background())
	defer h.sup.Stop()
	requireParked(t, h)

	ev := requireOneRejection(t, h.store)
	const want = "upstream answered 401; refresh refused: HTTP 400"
	mu.Lock()
	logged := sb.String()
	mu.Unlock()
	if !strings.HasPrefix(ev.Reason, want) || !strings.Contains(ev.Reason, "invalid_grant") || !strings.Contains(logged, want) {
		t.Errorf("stored reason %q, log:\n%s", ev.Reason, logged)
	}
	requireNoSecrets(t, ev.Reason+logged, "at-secret", "rt-secret", "/authorize?")
	// x/oauth2 sends a refused refresh twice while it detects the auth style
	if n := as.refreshCount(); n < 1 || n > 2 {
		t.Errorf("expected one refresh attempt, got %d requests", n)
	}
}

func TestFailingTokenEndpointRecordsNothing(t *testing.T) {
	as := newFakeAS(t)
	as.tokenStatus = 503
	path := t.TempDir() + "/state.db"
	seed(t, path, as.srv.URL+"/token", "dcr-client", "rt")
	h := newHarness(t, as, path)
	h.sup.Start(context.Background())
	defer h.sup.Stop()
	waitFor(t, "several retries", func() bool { return h.sup.Statuses()[0].Restarts >= 3 })
	if evs := loginEvents(t, h.store); len(evs) != 0 {
		t.Errorf("a 5xx must not be recorded: %+v", evs)
	}
}

func TestLoginHistorySurvivesReopenAndIgnoresRefreshes(t *testing.T) {
	as := newFakeAS(t)
	as.tokenTTL = 2 * time.Second // within oauth2's expiry margin, so every call refreshes
	path := t.TempDir() + "/state.db"
	h := newHarness(t, as, path)
	h.sup.Start(context.Background())
	defer h.sup.Stop()
	authURL, err := h.mgr.StartLogin(context.Background(), "p/notion")
	if err != nil {
		t.Fatal(err)
	}
	browse(t, authURL)
	waitFor(t, "ready", func() bool { return h.state() == "ready" })
	waitFor(t, "refreshes", func() bool {
		if _, err := accessToken(t, h.handler(t)); err != nil {
			t.Fatal(err)
		}
		return as.refreshCount() >= 3
	})
	waitFor(t, "login event", func() bool { return len(loginEvents(t, h.store)) > 0 })
	if evs := loginEvents(t, h.store); len(evs) != 1 || evs[0].Event != "logged_in" || evs[0].Upstream != "p/notion" || evs[0].Reason != "" {
		t.Fatalf("want exactly one login, got %+v", evs)
	}

	oh, err := h.mgr.Handler("p/notion")
	if err != nil {
		t.Fatal(err)
	}
	h.sup.Stop()
	as.mu.Lock()
	as.revoked = true
	as.mu.Unlock()
	ts, _ := oh.TokenSource(context.Background())
	for range 2 {
		if _, err := ts.Token(); !errors.Is(err, ErrLoginRequired) {
			t.Fatalf("token of a revoked login: %v", err)
		}
	}
	h.store.Close()

	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	evs := loginEvents(t, st)
	if len(evs) != 2 || evs[0].Event != "logged_in" || evs[1].Event != "rejected" || !strings.Contains(evs[1].Reason, "invalid_grant") {
		t.Errorf("after reopen: %+v", evs)
	}
}

func TestOldStateDBGetsHistoryAndKeepsCredentials(t *testing.T) {
	path := t.TempDir() + "/state.db"
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE upstream_oauth (
		id TEXT PRIMARY KEY, credentials TEXT NOT NULL, updated_at INTEGER NOT NULL);
		INSERT INTO upstream_oauth VALUES ('p/notion', '{"client_id":"old","token":{"access_token":"at","refresh_token":"rt"}}', 1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if evs := loginEvents(t, st); len(evs) != 0 {
		t.Errorf("unexpected events: %+v", evs)
	}
	creds, err := st.Load(context.Background(), "p/notion")
	if err != nil || creds.ClientID != "old" || creds.Token.RefreshToken != "rt" {
		t.Errorf("old credentials: %+v, %v", creds, err)
	}
}

func TestUnwritableHistoryBreaksNeitherLoginNorInvalidation(t *testing.T) {
	as := newFakeAS(t)
	var sb strings.Builder
	var mu sync.Mutex
	h := newHarnessFor(t, as, t.TempDir()+"/state.db", Upstream{}, lockedWriter{&sb, &mu})
	if _, err := h.store.db.Exec("DROP TABLE upstream_login_events"); err != nil {
		t.Fatal(err)
	}
	failures := func() int {
		mu.Lock()
		defer mu.Unlock()
		return strings.Count(sb.String(), "recording upstream login event")
	}
	h.sup.Start(context.Background())
	defer h.sup.Stop()
	authURL, err := h.mgr.StartLogin(context.Background(), "p/notion")
	if err != nil {
		t.Fatal(err)
	}
	browse(t, authURL)
	waitFor(t, "ready", func() bool { return h.state() == "ready" })
	waitFor(t, "failed login event in the log", func() bool { return failures() == 1 })

	as.mu.Lock()
	as.revoked = true
	as.mu.Unlock()
	h.call()
	waitFor(t, "needs_login", func() bool { return h.state() == "needs_login" })
	if _, err := h.store.Load(context.Background(), "p/notion"); !errors.Is(err, errNotFound) {
		t.Errorf("credentials should be deleted, got %v", err)
	}
	waitFor(t, "failed rejection event in the log", func() bool { return failures() == 2 })
}
