package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jegork/rusty-gateway/internal/supervisor"
)

// legacyUpstream is a sessionless server like mobbin: it negotiates
// 2025-11-25 and answers any newer Mcp-Protocol-Version with a 404 that
// carries a json-rpc error. Its "gone" tool always answers that way.
func legacyUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		body, _ := io.ReadAll(r.Body)
		if err := json.NewDecoder(bytes.NewReader(body)).Decode(&msg); err != nil {
			t.Errorf("bad request body %q: %v", body, err)
		}
		if len(msg.ID) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		notFound := func(code int, message string) {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":%d,"message":%q}}`, msg.ID, code, message)
		}
		if v := r.Header.Get("Mcp-Protocol-Version"); v > "2025-11-25" {
			notFound(-32000, "Unsupported protocol version: "+v)
			return
		}
		result := `{}`
		switch msg.Method {
		case "initialize":
			result = `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"legacy","version":"0"}}`
		case "tools/list":
			result = `{"tools":[{"name":"echo","inputSchema":{"type":"object"}},{"name":"gone","inputSchema":{"type":"object"}}]}`
		case "tools/call":
			if msg.Params.Name == "gone" {
				notFound(-32001, "Screen was deleted")
				return
			}
			result = fmt.Sprintf(`{"content":[{"type":"text","text":"pong"}],"structuredContent":%s}`, msg.Params.Arguments)
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, msg.ID, result)
	}))
	t.Cleanup(ts.Close)
	return ts
}

func TestModernClientCallsLegacyUpstream(t *testing.T) {
	f := setup(t, []Namespace{{Name: "p", Servers: []string{"s"}}},
		[]supervisor.Spec{{ID: "p/s", URL: legacyUpstream(t).URL}})
	s := f.connect(t, "p")
	if got := s.InitializeResult().ProtocolVersion; got != "2026-07-28" {
		t.Fatalf("client negotiated %q; the test needs a version the upstream lacks", got)
	}
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: "s__echo"})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || res.Content[0].(*mcp.TextContent).Text != "pong" {
		t.Fatalf("%+v", res)
	}
	if st := f.sup.Statuses()[0]; st.State != "ready" || st.Restarts != 0 {
		t.Errorf("upstream did not survive the call: %+v", st)
	}
}

func TestUpstream404ErrorReachesCaller(t *testing.T) {
	f := setup(t, []Namespace{{Name: "p", Servers: []string{"s"}}},
		[]supervisor.Spec{{ID: "p/s", URL: legacyUpstream(t).URL}})
	s := f.connect(t, "p")
	_, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: "s__gone"})
	if err == nil || !strings.Contains(err.Error(), "Screen was deleted") {
		t.Errorf("caller does not see the upstream's message: %v", err)
	}
	if _, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: "s__echo"}); err != nil {
		t.Errorf("call after the 404: %v", err)
	}
	if st := f.sup.Statuses()[0]; st.State != "ready" || st.Restarts != 0 {
		t.Errorf("upstream did not survive the 404: %+v", st)
	}
}

func TestNumbersSurviveMetaCall(t *testing.T) {
	f := setup(t, []Namespace{{Name: "p", Servers: []string{"s"}, Discovery: DiscoverySearch}},
		[]supervisor.Spec{{ID: "p/s", URL: legacyUpstream(t).URL}})
	s := f.connect(t, "p")
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: "call_tool",
		Arguments: json.RawMessage(`{"name":"s__echo","arguments":{"big":9007199254740993,"whole":3.0,"exp":1e2}}`)})
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"big":9007199254740993,"exp":1e2,"whole":3.0}`; string(got) != want {
		t.Errorf("got %s, want %s", got, want)
	}
}
