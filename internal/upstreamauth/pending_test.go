package upstreamauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type click struct {
	url string
	err error
}

func (h *harness) click(ctx context.Context) <-chan click {
	ch := make(chan click, 1)
	go func() {
		u, err := h.mgr.StartLogin(ctx, "p/notion")
		ch <- click{u, err}
	}()
	return ch
}

// stallRegistration holds logins between their start and the moment their url
// is known, until the returned func is called.
func (f *fakeAS) stallRegistration(t *testing.T) (release func()) {
	hold := make(chan struct{})
	f.set(func() { f.holdRegister = hold })
	released := false
	release = func() {
		if !released {
			released = true
			f.set(func() { f.holdRegister = nil })
			close(hold)
		}
	}
	// a server with a stalled handler cannot be closed
	t.Cleanup(release)
	return release
}

func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestLoginEndpointReturnsLoginStartedByAutoLogin(t *testing.T) {
	as := newFakeAS(t)
	h := newHarness(t, as, t.TempDir()+"/state.db")
	h.sup.Start(context.Background())
	defer h.sup.Stop()
	h.mgr.AutoLogin(testContext(t))
	waitFor(t, "pending login", func() bool { return h.mgr.PendingLogin("p/notion") != "" })
	pending := h.mgr.PendingLogin("p/notion")

	mux := http.NewServeMux()
	mux.Handle("GET /oauth/upstream/{ns}/{server}/login", h.mgr.LoginHandler())
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", LoginPath("p/notion"), nil))
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); rec.Code != 200 || err != nil {
		t.Fatalf("login endpoint: %d %s", rec.Code, rec.Body)
	}
	if body["open"] != pending || len(body) != 1 {
		t.Error("endpoint did not return the pending login's url")
	}
	browse(t, body["open"])
	waitFor(t, "ready", func() bool { return h.state() == "ready" })
	if n := as.clientCount(); n != 1 {
		t.Errorf("%d client registrations, want 1", n)
	}
}

func TestClicksWhileLoginStartsShareIt(t *testing.T) {
	as := newFakeAS(t)
	h := newHarness(t, as, t.TempDir()+"/state.db")
	release := as.stallRegistration(t)
	clicks := []<-chan click{h.click(testContext(t)), h.click(testContext(t)), h.click(testContext(t))}
	waitFor(t, "registration", func() bool { return as.clientCount() > 0 })

	short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if c := <-h.click(short); !errors.Is(c.err, context.DeadlineExceeded) {
		t.Errorf("click must wait for the url until its context ends, got %v", c.err)
	}
	release()

	var first string
	for i, ch := range clicks {
		c := <-ch
		if c.err != nil || c.url == "" {
			t.Fatalf("click %d: %v", i, c.err)
		}
		if i == 0 {
			first = c.url
		} else if c.url != first {
			t.Errorf("click %d got another login", i)
		}
	}
	if n := as.clientCount(); n != 1 {
		t.Errorf("%d client registrations, want 1", n)
	}
	browse(t, first)
	waitFor(t, "credentials", func() bool { _, err := h.mgr.Handler("p/notion"); return err == nil })
}

// a browser drops the first request when a link is clicked twice
func TestAbandonedClickDoesNotFailTheNext(t *testing.T) {
	as := newFakeAS(t)
	h := newHarness(t, as, t.TempDir()+"/state.db")
	release := as.stallRegistration(t)
	ctx, abandon := context.WithCancel(context.Background())
	first := h.click(ctx)
	waitFor(t, "registration", func() bool { return as.clientCount() > 0 })
	second := h.click(testContext(t))
	abandon()
	if c := <-first; !errors.Is(c.err, context.Canceled) {
		t.Errorf("abandoned click: %v", c.err)
	}
	release()
	c := <-second
	if c.err != nil {
		t.Fatalf("second click: %v", c.err)
	}
	if n := as.clientCount(); n != 1 {
		t.Errorf("%d client registrations, want 1", n)
	}
	browse(t, c.url)
	waitFor(t, "credentials", func() bool { _, err := h.mgr.Handler("p/notion"); return err == nil })
}

func TestFailedStartFailsWaitingClicks(t *testing.T) {
	as := newFakeAS(t)
	h := newHarness(t, as, t.TempDir()+"/state.db")
	as.set(func() { as.registerErr = true })
	release := as.stallRegistration(t)
	first := h.click(testContext(t))
	waitFor(t, "registration", func() bool { return as.clientCount() > 0 })
	second := h.click(testContext(t))
	select {
	case c := <-second:
		t.Fatalf("second click did not wait for the url: %v", c.err)
	case <-time.After(50 * time.Millisecond):
	}
	release()
	for name, ch := range map[string]<-chan click{"first": first, "second": second} {
		select {
		case c := <-ch:
			if c.err == nil || errors.Is(c.err, context.DeadlineExceeded) {
				t.Errorf("%s click: want the failed start, got %v", name, c.err)
			}
		case <-time.After(6 * time.Second):
			t.Errorf("%s click hangs", name)
		}
	}
	as.set(func() { as.registerErr = false })
	h.login(t)
}

func TestReauthorizationClickedTwice(t *testing.T) {
	as := newFakeAS(t)
	h := newHarness(t, as, t.TempDir()+"/state.db")
	h.login(t)
	h.sup.Start(context.Background())
	defer h.sup.Stop()
	before := h.storedToken(t)

	first := <-h.click(testContext(t))
	second := <-h.click(testContext(t))
	if first.err != nil || second.err != nil || first.url != second.url {
		t.Fatalf("clicks did not share a login: %v, %v", first.err, second.err)
	}
	if tok, err := accessToken(t, h.handler(t)); err != nil || tok != before || h.storedToken(t) != before {
		t.Errorf("pending login disturbed the existing credentials: %v", err)
	}
	if h.state() != "ready" || h.call() != nil {
		t.Errorf("pending login disturbed the session: %s", h.state())
	}

	pending := make(chan string, 1)
	h.mgr.OnLogin = func(id string) { pending <- h.mgr.PendingLogin(id) }
	browse(t, second.url)
	select {
	case u := <-pending:
		if u != "" {
			t.Error("a completed login is still offered to the next click")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not complete")
	}
	if h.storedToken(t) == before {
		t.Error("credentials were not replaced")
	}
	if c := <-h.click(testContext(t)); c.err != nil || c.url == first.url {
		t.Errorf("click after completion did not start a fresh login: %v", c.err)
	}
}

func TestClickAfterLapseStartsFreshLogin(t *testing.T) {
	as := newFakeAS(t)
	h := newHarness(t, as, t.TempDir()+"/state.db")
	h.mgr.loginTimeout = 500 * time.Millisecond
	first := <-h.click(testContext(t))
	if first.err != nil {
		t.Fatal(first.err)
	}
	waitFor(t, "lapse", func() bool { return h.mgr.PendingLogin("p/notion") == "" })
	h.mgr.loginTimeout = time.Minute
	second := <-h.click(testContext(t))
	if second.err != nil || second.url == first.url {
		t.Fatalf("click after the lapse did not start a fresh login: %v", second.err)
	}
	browse(t, second.url)
	waitFor(t, "credentials", func() bool { _, err := h.mgr.Handler("p/notion"); return err == nil })
}
