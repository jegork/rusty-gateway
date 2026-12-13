package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func legacyServer(t *testing.T, stateless bool, intercept func(w http.ResponseWriter, r *http.Request, method string) bool) *httptest.Server {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "legacy", Version: "0"}, nil)
	srv.AddTool(&mcp.Tool{Name: "echo", InputSchema: json.RawMessage(`{"type":"object"}`)},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "pong"}}}, nil
		})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: stateless})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var msg struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(body, &msg)
		if msg.Method == "server/discover" {
			http.Error(w, "unsupported", http.StatusBadRequest)
			return
		}
		if !intercept(w, r, msg.Method) {
			h.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

// servers report a forgotten session, for example after a redeploy, as a 404
// with a json-rpc error; the spec then wants a new initialize. without pings
// nothing else would notice it for minutes.
func TestForgottenSessionReconnects(t *testing.T) {
	for name, body := range map[string]string{
		"typescript sdk": `{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"Session not found"}}`,
		"python sdk":     `{"jsonrpc":"2.0","id":"server-error","error":{"code":-32600,"message":"Session not found"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			var forgotten atomic.Value
			forgotten.Store("")
			ts := legacyServer(t, false, func(w http.ResponseWriter, r *http.Request, method string) bool {
				sid := r.Header.Get("Mcp-Session-Id")
				if method == "tools/call" && forgotten.Load() == "" {
					forgotten.Store(sid)
				}
				if sid == "" || sid != forgotten.Load() {
					return false
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, body)
				return true
			})
			s := New([]Spec{{ID: "ns/legacy", URL: ts.URL, NoPing: true}}, fastOpts())
			s.Start(context.Background())
			defer s.Stop()

			u, _ := s.Get("ns/legacy")
			if _, err := u.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"}); err == nil {
				t.Fatal("the call on the forgotten session should fail")
			}
			waitFor(t, "a new session", func() bool {
				_, err := u.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo"})
				return err == nil
			})
			if st := u.Status(); st.Restarts != 1 {
				t.Errorf("want exactly one reconnect: %+v", st)
			}
		})
	}
}

// a ping the server does not implement must not cause a reconnect loop,
// whatever the body of its 404 is
func TestPingAnsweredWith404(t *testing.T) {
	for name, body := range map[string]string{
		"plain text":     "404 page not found",
		"json-rpc error": `{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"Unknown request"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			ts := legacyServer(t, true, func(w http.ResponseWriter, _ *http.Request, method string) bool {
				if method != "ping" {
					return false
				}
				if strings.HasPrefix(body, "{") {
					w.Header().Set("Content-Type", "application/json")
				}
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, body)
				return true
			})
			s := New([]Spec{{ID: "ns/noping", URL: ts.URL}}, fastOpts())
			s.Start(context.Background())
			defer s.Stop()
			time.Sleep(time.Second)
			if st := s.Statuses()[0]; st.State != "ready" || st.Restarts > 1 {
				t.Errorf("reconnects on an unsupported ping: %+v", st)
			}
		})
	}
}
