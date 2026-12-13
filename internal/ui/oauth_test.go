package ui

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/jegork/rusty-gateway/internal/gateway"
	"github.com/jegork/rusty-gateway/internal/supervisor"
	"github.com/jegork/rusty-gateway/internal/upstreamauth"
)

func TestOAuthLoginRedirectsToPendingLogin(t *testing.T) {
	var as *httptest.Server
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+as.URL+`/.well-known/oauth-protected-resource/mcp"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"resource": as.URL + "/mcp", "authorization_servers": []string{as.URL}})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"issuer": as.URL, "authorization_endpoint": as.URL + "/authorize", "token_endpoint": as.URL + "/token",
			"response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"none"},
		})
	})
	as = httptest.NewServer(mux)
	defer as.Close()

	log := slog.New(slog.DiscardHandler)
	store, err := upstreamauth.OpenStore(t.TempDir() + "/state.db")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	mgr, err := upstreamauth.New("http://gw.example", store, []upstreamauth.Upstream{{
		ID: "p/notion", URL: as.URL + "/mcp", Preregistered: &oauthex.ClientCredentials{ClientID: "gw"},
	}}, log)
	if err != nil {
		t.Fatal(err)
	}
	sup := supervisor.New(nil, supervisor.Options{Logger: log})
	gw := gateway.New(sup, []gateway.Namespace{{Name: "p"}}, gateway.Options{Logger: log})
	u, err := New(context.Background(), Deps{Supervisor: sup, Gateway: gw, Token: "t0k", Logger: log, OAuth: mgr})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(u.Handler())
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgr.AutoLogin(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for mgr.PendingLogin("p/notion") == "" {
		if time.Now().After(deadline) {
			t.Fatal("no login pending after startup")
		}
		time.Sleep(10 * time.Millisecond)
	}
	pending := mgr.PendingLogin("p/notion")
	if !strings.HasPrefix(pending, as.URL+"/authorize?") {
		t.Fatalf("unexpected authorization url %s", pending)
	}

	c := client(t)
	if _, err := c.PostForm(srv.URL+"/ui/login", url.Values{"token": {"t0k"}}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		res, err := c.Get(srv.URL + "/ui/oauth/p/notion/login")
		if err != nil {
			t.Fatal(err)
		}
		body := readAll(res)
		if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != pending {
			t.Fatalf("login page: %d %s", res.StatusCode, body)
		}
	}
}
