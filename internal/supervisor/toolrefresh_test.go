package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// mutableRemote is a stateless remote whose tool list can change between
// requests without it ever sending list_changed, like a redeployed server
// behind a stable address.
type mutableRemote struct {
	srv       *httptest.Server
	mu        sync.Mutex
	tools     []string
	listCalls atomic.Int32
	// failList makes tools/list answer 500 while the rest keeps working
	failList atomic.Bool
}

func newMutableRemote(t *testing.T, tools ...string) *mutableRemote {
	t.Helper()
	m := &mutableRemote{tools: tools}
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		srv := mcp.NewServer(&mcp.Implementation{Name: "remarkable-ish", Version: "0"}, nil)
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, name := range m.tools {
			srv.AddTool(&mcp.Tool{Name: name, InputSchema: json.RawMessage(`{"type":"object"}`)},
				func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					return &mcp.CallToolResult{}, nil
				})
		}
		return srv
	}, &mcp.StreamableHTTPOptions{Stateless: true})
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if bytes.Contains(body, []byte(`"method":"tools/list"`)) {
			m.listCalls.Add(1)
			if m.failList.Load() {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mutableRemote) setTools(tools ...string) {
	m.mu.Lock()
	m.tools = tools
	m.mu.Unlock()
}

// refreshOpts counts OnChange calls; NoPing on the spec mirrors a 2026-07-28
// session where nothing else touches the upstream periodically.
func refreshOpts(changes *atomic.Int32) Options {
	opts := fastOpts()
	opts.ToolRefreshInterval = 50 * time.Millisecond
	opts.OnChange = func(string) { changes.Add(1) }
	return opts
}

func TestRemoteToolRefreshUnchangedListIsQuiet(t *testing.T) {
	remote := newMutableRemote(t, "a", "b")
	var changes atomic.Int32
	s := New([]Spec{{ID: "ns/remote", URL: remote.srv.URL, NoPing: true}}, refreshOpts(&changes))
	s.Start(context.Background())
	defer s.Stop()
	if st := s.Statuses()[0]; st.State != "ready" || st.Tools != 2 {
		t.Fatalf("%+v", st)
	}

	before, lists := changes.Load(), remote.listCalls.Load()
	waitFor(t, "periodic tools/list", func() bool { return remote.listCalls.Load() >= lists+3 })
	if got := changes.Load(); got != before {
		t.Errorf("an unchanged tool list must not call OnChange, got %d extra calls", got-before)
	}
	if st := s.Statuses()[0]; st.State != "ready" || st.Restarts != 0 {
		t.Errorf("refresh disturbed a healthy upstream: %+v", st)
	}
}

func TestRemoteToolRefreshPicksUpNewToolOnce(t *testing.T) {
	remote := newMutableRemote(t, "a", "b", "c", "d", "e")
	var changes atomic.Int32
	s := New([]Spec{{ID: "ns/remarkable", URL: remote.srv.URL, NoPing: true}}, refreshOpts(&changes))
	s.Start(context.Background())
	defer s.Stop()
	before := changes.Load()

	remote.setTools("a", "b", "c", "d", "e", "send_web_page")
	waitFor(t, "sixth tool", func() bool { return s.Statuses()[0].Tools == 6 })
	lists := remote.listCalls.Load()
	waitFor(t, "more refreshes", func() bool { return remote.listCalls.Load() >= lists+3 })
	if got := changes.Load() - before; got != 1 {
		t.Errorf("a changed tool list should call OnChange once, got %d", got)
	}
	u, _ := s.Get("ns/remarkable")
	if tools := u.Tools(); tools[len(tools)-1].Name != "send_web_page" {
		t.Errorf("tools: %v", tools)
	}
	if st := s.Statuses()[0]; st.Restarts != 0 {
		t.Errorf("picking up a new tool must not reconnect: %+v", st)
	}
}

func TestRemoteToolRefreshFailureReconnects(t *testing.T) {
	remote := newMutableRemote(t, "a")
	var changes atomic.Int32
	s := New([]Spec{{ID: "ns/remote", URL: remote.srv.URL, NoPing: true}}, refreshOpts(&changes))
	s.Start(context.Background())
	defer s.Stop()

	remote.failList.Store(true)
	waitFor(t, "session ended by failed refresh", func() bool {
		st := s.Statuses()[0]
		return st.State == "starting" && st.Restarts >= 1 && st.Error != ""
	})
	remote.failList.Store(false)
	waitFor(t, "reconnected", func() bool { return s.Statuses()[0].State == "ready" })
	if st := s.Statuses()[0]; st.Tools != 1 || st.Error != "" {
		t.Errorf("%+v", st)
	}
}
