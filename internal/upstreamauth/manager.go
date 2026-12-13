// Package upstreamauth makes the gateway an OAuth client toward remote
// upstreams that require it: it runs the browser authorization once, stores
// the resulting credentials, and hands the supervisor a refreshing token
// source afterwards.
package upstreamauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"

	"github.com/jegork/rusty-gateway/internal/supervisor"
)

const (
	CallbackPath       = "/oauth/callback"
	ClientMetadataPath = "/oauth/client.json"
	// a started login stays valid this long; AutoLogin starts a new one
	// (and logs a new url) when it lapses
	loginTimeout = time.Hour
	eventTimeout = 2 * time.Second
	// the authorization server chooses the text of a reason, so it is bounded
	maxReasonLen = 300
)

// ErrLoginRequired is the supervisor's sentinel so the two packages agree.
var ErrLoginRequired = supervisor.ErrLoginRequired

// LoginPath is the authenticated endpoint that starts a login for upstream id.
func LoginPath(id string) string { return "/oauth/upstream/" + id + "/login" }

// Upstream describes one OAuth-protected remote server.
type Upstream struct {
	ID  string
	URL string
	// Preregistered, if set, is used instead of CIMD/DCR.
	Preregistered *oauthex.ClientCredentials
	// Headers are sent on oauth requests to the upstream's own origin, so
	// discovery and token calls pass a gate such as cloudflare access.
	Headers map[string]string
}

type Manager struct {
	publicURL string
	store     *Store
	log       *slog.Logger
	http      *http.Client
	// loginTimeout is a field so tests can let a login lapse
	loginTimeout time.Duration
	// OnInvalidate is called when stored credentials are found to be dead,
	// so the supervisor can drop the session and show needs_login.
	OnInvalidate func(id string)
	// OnLogin is called after a login replaced existing credentials, so the
	// supervisor reconnects with the new token (and any new scopes).
	OnLogin func(id string)

	mu      sync.Mutex
	entries map[string]*entry
}

type entry struct {
	up    Upstream
	http  *http.Client
	login *login        // nil until credentials exist
	ready chan struct{} // closed when login becomes non-nil

	pending *pendingLogin // interactive login, if any
}

type pendingLogin struct {
	code    chan sdkauth.AuthorizationResult
	started chan struct{} // closed once url or err is set
	state   string
	url     string
	err     error
}

// Managed reports whether id is an oauth upstream.
func (m *Manager) Managed(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.entries[id]
	return ok
}

// PendingLogin returns the authorization URL of an in-progress login for
// id, or "" when there is none.
func (m *Manager) PendingLogin(id string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.entries[id]; ok && e.pending != nil {
		return e.pending.url
	}
	return ""
}

func New(publicURL string, store *Store, upstreams []Upstream, log *slog.Logger) (*Manager, error) {
	m := &Manager{
		publicURL: publicURL, store: store, log: log,
		http:         &http.Client{Timeout: 30 * time.Second},
		loginTimeout: loginTimeout,
		entries:      map[string]*entry{},
	}
	for _, up := range upstreams {
		e := &entry{up: up, http: upstreamClient(m.http, up), ready: make(chan struct{})}
		creds, err := store.Load(context.Background(), up.ID)
		switch {
		case err == nil:
			e.login = m.newLogin(e, creds)
			close(e.ready)
			log.Info("upstream oauth credentials loaded", "upstream", up.ID)
		case errors.Is(err, errNotFound):
			log.Info("no stored oauth credentials, login url follows once the server is up", "upstream", up.ID)
		default:
			return nil, fmt.Errorf("load credentials for %s: %w", up.ID, err)
		}
		m.entries[up.ID] = e
	}
	return m, nil
}

// Handler implements supervisor.OAuthProvider.
func (m *Manager) Handler(id string) (sdkauth.OAuthHandler, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[id]
	if !ok {
		return nil, fmt.Errorf("%s: not an oauth upstream", id)
	}
	if e.login == nil {
		return nil, ErrLoginRequired
	}
	return e.login, nil
}

// Wait implements supervisor.OAuthProvider: it blocks until credentials for
// id exist or ctx ends.
func (m *Manager) Wait(ctx context.Context, id string) error {
	m.mu.Lock()
	e, ok := m.entries[id]
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("%s: not an oauth upstream", id)
	}
	select {
	case <-e.ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) invalidate(l *login, reason string) {
	if !m.dropCredentials(l) {
		return
	}
	id := l.e.up.ID
	m.log.Warn("upstream credentials rejected, login required again", "upstream", id, "reason", reason)
	if m.OnInvalidate != nil {
		go m.OnInvalidate(id)
	}
	m.recordEvent(id, eventRejected, reason)
}

// dropCredentials reports whether l was the current login and is now gone.
func (m *Manager) dropCredentials(l *login) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := l.e
	if e.login != l {
		return false
	}
	e.login = nil
	e.ready = make(chan struct{})
	if err := m.store.Delete(context.Background(), e.up.ID); err != nil {
		m.log.Error("deleting upstream credentials", "upstream", e.up.ID, "err", err)
	}
	return true
}

// saveRenewed stores l's token unless a newer login took its place. The lock
// is held across the write so the two cannot interleave.
func (m *Manager) saveRenewed(l *login) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l.e.login != l {
		return nil
	}
	return m.store.Save(context.Background(), l.e.up.ID, credentials(l.cfg, l.tok))
}

// install stores a completed login and makes it the current one, reporting
// whether it replaced another.
func (m *Manager) install(e *entry, creds *Credentials) (replaced bool, err error) {
	l := m.newLogin(e, creds)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.store.Save(context.Background(), e.up.ID, creds); err != nil {
		return false, err
	}
	replaced = e.login != nil
	e.login = l
	if !replaced {
		close(e.ready)
	}
	return replaced, nil
}

// recordEvent must not be called with m.mu held: a slow disk would then stall
// every upstream over a history row.
func (m *Manager) recordEvent(id, event, reason string) {
	ctx, cancel := context.WithTimeout(context.Background(), eventTimeout)
	defer cancel()
	if err := m.store.recordEvent(ctx, id, event, reason); err != nil {
		m.log.Error("recording upstream login event", "upstream", id, "event", event, "err", err)
	}
}

// AutoLogin starts a login for every upstream without credentials and logs
// the URL to open, repeating whenever a pending login lapses, until ctx ends
// or the upstream is logged in.
func (m *Manager) AutoLogin(ctx context.Context) {
	m.mu.Lock()
	var pending []*entry
	for _, e := range m.entries {
		if e.login == nil {
			pending = append(pending, e)
		}
	}
	m.mu.Unlock()
	for _, e := range pending {
		go m.autoLogin(ctx, e)
	}
}

func (m *Manager) autoLogin(ctx context.Context, e *entry) {
	for {
		m.mu.Lock()
		ready := e.ready
		m.mu.Unlock()
		u, err := m.StartLogin(ctx, e.up.ID)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			m.log.Error("could not start upstream login; retry via the login endpoint", "upstream", e.up.ID, "err", err)
			return
		}
		m.log.Warn("upstream needs login: open this url in a browser", "upstream", e.up.ID, "url", u, "valid_for", m.loginTimeout.String())
		select {
		case <-ready:
			return
		case <-ctx.Done():
			return
		case <-time.After(m.loginTimeout + time.Second):
		}
	}
}

// CheckpointDaily folds the state db's wal once a day until ctx ends.
func (m *Manager) CheckpointDaily(ctx context.Context) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := m.store.Checkpoint(ctx); err != nil && ctx.Err() == nil {
				m.log.Error("state wal checkpoint failed", "err", err)
			}
		}
	}
}

// StartLogin runs the authorization flow for an upstream in the background
// and returns the URL the user must open. The flow completes when the
// authorization server redirects to CallbackPath. It also serves as
// re-authorization for an upstream that already has credentials, for
// example to grant scopes added on the provider's side. While a login is
// pending, every call returns that login's URL.
func (m *Manager) StartLogin(ctx context.Context, id string) (string, error) {
	m.mu.Lock()
	e, ok := m.entries[id]
	if !ok {
		m.mu.Unlock()
		return "", fmt.Errorf("%s: not an oauth upstream", id)
	}
	p := e.pending
	if p == nil {
		p = &pendingLogin{code: make(chan sdkauth.AuthorizationResult, 1), started: make(chan struct{})}
		e.pending = p
		// not bound to ctx: a caller that leaves must not fail the others
		go m.runLogin(e, p)
	}
	m.mu.Unlock()
	select {
	case <-p.started:
		return p.url, p.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (m *Manager) runLogin(e *entry, p *pendingLogin) {
	ctx, cancel := context.WithTimeout(context.Background(), m.loginTimeout)
	defer cancel()

	// the sdk needs the server's 401 challenge to discover its authorization server
	probe, err := http.NewRequestWithContext(ctx, http.MethodPost, e.up.URL, nil)
	if err != nil {
		m.endLogin(e, p, err)
		return
	}
	probe.Header.Set("Content-Type", "application/json")
	probe.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := e.http.Do(probe)
	if err != nil {
		m.endLogin(e, p, fmt.Errorf("probe %s: %w", e.up.URL, err))
		return
	}
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		resp.Body.Close()
		m.endLogin(e, p, fmt.Errorf("probe %s: expected 401, got %d", e.up.URL, resp.StatusCode))
		return
	}

	var creds *Credentials // set by a successful code exchange
	cfg := &sdkauth.AuthorizationCodeHandlerConfig{
		RedirectURL:         m.publicURL + CallbackPath,
		RequestRefreshToken: true,
		Client:              e.http,
		AuthorizationCodeFetcher: func(ctx context.Context, args *sdkauth.AuthorizationArgs) (*sdkauth.AuthorizationResult, error) {
			u, err := url.Parse(args.URL)
			if err != nil {
				return nil, err
			}
			m.mu.Lock()
			p.state, p.url = u.Query().Get("state"), args.URL
			m.mu.Unlock()
			close(p.started)
			select {
			case res := <-p.code:
				return &res, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
		NewTokenSource: func(_ context.Context, cfg *oauth2.Config, tok *oauth2.Token) (oauth2.TokenSource, error) {
			creds = credentials(cfg, tok)
			return oauth2.StaticTokenSource(tok), nil
		},
	}
	if e.up.Preregistered != nil {
		cfg.PreregisteredClient = e.up.Preregistered
	} else {
		// CIMD requires an https client id; over plain http only DCR is possible
		if strings.HasPrefix(m.publicURL, "https://") {
			cfg.ClientIDMetadataDocumentConfig = &sdkauth.ClientIDMetadataDocumentConfig{URL: m.publicURL + ClientMetadataPath}
		}
		cfg.DynamicClientRegistrationConfig = &sdkauth.DynamicClientRegistrationConfig{Metadata: m.clientMetadata()}
	}
	h, err := sdkauth.NewAuthorizationCodeHandler(cfg)
	if err != nil {
		resp.Body.Close()
		m.endLogin(e, p, err)
		return
	}

	err = h.Authorize(ctx, probe, resp)
	if err == nil && creds == nil {
		// the sdk ignores a 403 that does not ask for authorization
		err = errors.New("upstream did not ask for a login")
	}
	var replaced bool
	if err == nil {
		replaced, err = m.install(e, creds)
	}
	m.endLogin(e, p, errors.New("authorization could not be started; see log"))
	id := e.up.ID
	if err != nil {
		m.log.Error("upstream login failed", "upstream", id, "err", err)
		return
	}
	m.log.Info("upstream login complete", "upstream", id, "replaced_existing", replaced)
	m.recordEvent(id, eventLoggedIn, "")
	if replaced && m.OnLogin != nil {
		m.OnLogin(id)
	}
}

// endLogin makes room for the next login; startErr goes to the callers still
// waiting for p's url, if it never got one.
func (m *Manager) endLogin(e *entry, p *pendingLogin, startErr error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e.pending = nil
	if p.url == "" {
		p.err = startErr
		close(p.started)
	}
}

// CallbackHandler receives the authorization server's redirect.
func (m *Manager) CallbackHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		state := q.Get("state")
		m.mu.Lock()
		var target *pendingLogin
		var id string
		for _, e := range m.entries {
			if e.pending != nil && state != "" && e.pending.state == state {
				target, id = e.pending, e.up.ID
				break
			}
		}
		m.mu.Unlock()
		if target == nil {
			http.Error(w, "no login in progress for this state", http.StatusBadRequest)
			return
		}
		if e := q.Get("error"); e != "" {
			http.Error(w, "authorization server returned "+e+": "+q.Get("error_description"), http.StatusBadRequest)
			return
		}
		select {
		case target.code <- sdkauth.AuthorizationResult{Code: q.Get("code"), State: state, Iss: q.Get("iss")}:
		default:
		}
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "login for %s received, you can close this tab\n", id)
	})
}

// LoginHandler serves GET /oauth/upstream/{ns}/{server}/login and returns
// the URL to open.
func (m *Manager) LoginHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := m.StartLogin(r.Context(), r.PathValue("ns")+"/"+r.PathValue("server"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"open": u})
	})
}

// ClientMetadataHandler serves the gateway's Client ID Metadata Document.
func (m *Manager) ClientMetadataHandler() http.Handler {
	md := m.clientMetadata()
	doc := map[string]any{
		"client_id": m.publicURL + ClientMetadataPath, "client_name": md.ClientName, "client_uri": md.ClientURI,
		"redirect_uris": md.RedirectURIs, "grant_types": md.GrantTypes, "response_types": md.ResponseTypes,
		"token_endpoint_auth_method": md.TokenEndpointAuthMethod,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(doc)
	})
}

func (m *Manager) clientMetadata() *oauthex.ClientRegistrationMetadata {
	return &oauthex.ClientRegistrationMetadata{
		ClientName:              "rusty-gateway",
		ClientURI:               m.publicURL,
		RedirectURIs:            []string{m.publicURL + CallbackPath},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "none",
	}
}

// upstreamClient adds up.Headers to requests for the upstream's origin only:
// the authorization server may be a third party that must not see them.
func upstreamClient(base *http.Client, up Upstream) *http.Client {
	u, err := url.Parse(up.URL)
	if len(up.Headers) == 0 || err != nil {
		return base
	}
	c := *base
	c.Transport = originHeaderTransport{scheme: u.Scheme, host: u.Host, headers: up.Headers}
	return &c
}

type originHeaderTransport struct {
	scheme, host string
	headers      map[string]string
}

func (t originHeaderTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme == t.scheme && r.URL.Host == t.host {
		r = r.Clone(r.Context())
		for k, v := range t.headers {
			r.Header.Set(k, v)
		}
	}
	return http.DefaultTransport.RoundTrip(r)
}
