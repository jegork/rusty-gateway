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
	up      Upstream
	http    *http.Client
	handler sdkauth.OAuthHandler // nil until credentials exist
	ready   chan struct{}        // closed when handler becomes non-nil

	// pending interactive login, if any
	loginState string
	loginURL   string
	code       chan sdkauth.AuthorizationResult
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
	if e, ok := m.entries[id]; ok && e.code != nil {
		return e.loginURL
	}
	return ""
}

func New(publicURL string, store *Store, upstreams []Upstream, log *slog.Logger) (*Manager, error) {
	m := &Manager{
		publicURL: publicURL, store: store, log: log,
		http:    &http.Client{Timeout: 30 * time.Second},
		entries: map[string]*entry{},
	}
	for _, up := range upstreams {
		e := &entry{up: up, http: upstreamClient(m.http, up), ready: make(chan struct{})}
		creds, err := store.Load(context.Background(), up.ID)
		switch {
		case err == nil:
			e.handler = m.handlerFor(e, creds)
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
	if e.handler == nil {
		return nil, ErrLoginRequired
	}
	return e.handler, nil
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

// handlerFor builds a handler that only ever refreshes; if the server demands
// a new authorization the stored credentials are dropped and the upstream
// goes back to needing an interactive login.
func (m *Manager) handlerFor(e *entry, creds *Credentials) sdkauth.OAuthHandler {
	cfg := creds.config()
	refreshCtx := context.WithValue(context.Background(), oauth2.HTTPClient, e.http)
	h, err := sdkauth.NewAuthorizationCodeHandler(&sdkauth.AuthorizationCodeHandlerConfig{
		PreregisteredClient: &oauthex.ClientCredentials{ClientID: creds.ClientID},
		RedirectURL:         m.publicURL + CallbackPath,
		AuthorizationCodeFetcher: func(context.Context, *sdkauth.AuthorizationArgs) (*sdkauth.AuthorizationResult, error) {
			m.invalidate(e, "upstream demanded a new authorization although a token was sent")
			return nil, ErrLoginRequired
		},
		Client:             e.http,
		InitialTokenSource: m.persisting(e, cfg, cfg.TokenSource(refreshCtx, creds.Token), creds.Token),
	})
	if err != nil {
		// config is static, so this is a programming error
		panic(err)
	}
	return h
}

func (m *Manager) invalidate(e *entry, reason string) {
	if !m.dropCredentials(e) {
		return
	}
	m.log.Warn("upstream credentials rejected, login required again", "upstream", e.up.ID, "reason", reason)
	if m.OnInvalidate != nil {
		go m.OnInvalidate(e.up.ID)
	}
	m.recordEvent(e.up.ID, eventRejected, reason)
}

// dropCredentials reports whether there was a login to drop.
func (m *Manager) dropCredentials(e *entry) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e.handler == nil {
		return false
	}
	e.handler = nil
	e.ready = make(chan struct{})
	if err := m.store.Delete(context.Background(), e.up.ID); err != nil {
		m.log.Error("deleting upstream credentials", "upstream", e.up.ID, "err", err)
	}
	return true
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

// persisting wraps a token source so refreshed tokens are written back and
// a rejected refresh token sends the upstream back to needing a login.
func (m *Manager) persisting(e *entry, cfg *oauth2.Config, inner oauth2.TokenSource, last *oauth2.Token) oauth2.TokenSource {
	return &persistingSource{m: m, e: e, cfg: cfg, inner: inner, last: last}
}

type persistingSource struct {
	m     *Manager
	e     *entry
	cfg   *oauth2.Config
	inner oauth2.TokenSource
	mu    sync.Mutex
	last  *oauth2.Token
}

func (p *persistingSource) Token() (*oauth2.Token, error) {
	tok, err := p.inner.Token()
	if err != nil {
		if !loginDead(err) {
			return nil, err
		}
		reason := p.refusalReason(err)
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && clientRejected(re.ErrorCode) && p.e.up.Preregistered != nil {
			p.m.log.Error("authorization server rejected the configured client; check oauth_client_id and oauth_client_secret_env",
				"upstream", p.e.up.ID, "client_id", p.cfg.ClientID, "reason", reason)
		}
		p.m.invalidate(p.e, reason)
		return nil, fmt.Errorf("%w: %s", ErrLoginRequired, reason)
	}
	p.mu.Lock()
	changed := p.last == nil || tok.AccessToken != p.last.AccessToken || tok.RefreshToken != p.last.RefreshToken
	p.last = tok
	p.mu.Unlock()
	if changed {
		creds := &Credentials{
			ClientID: p.cfg.ClientID, ClientSecret: p.cfg.ClientSecret, Scopes: p.cfg.Scopes,
			AuthURL: p.cfg.Endpoint.AuthURL, TokenURL: p.cfg.Endpoint.TokenURL, AuthStyle: p.cfg.Endpoint.AuthStyle,
			Token: tok,
		}
		if err := p.m.store.Save(context.Background(), p.e.up.ID, creds); err != nil {
			p.m.log.Error("saving refreshed upstream token", "upstream", p.e.up.ID, "err", err)
		}
	}
	return tok, nil
}

// refusalReason describes an error that loginDead accepted. It never uses
// RetrieveError.Error(), which can carry the raw response body.
func (p *persistingSource) refusalReason(err error) string {
	var re *oauth2.RetrieveError
	if !errors.As(err, &re) {
		return "token expired and refresh token is not set"
	}
	reason := "refresh refused:"
	if re.Response != nil {
		reason += fmt.Sprintf(" HTTP %d", re.Response.StatusCode)
	}
	if re.ErrorCode == "" {
		return reason + ", no OAuth error code"
	}
	reason += fmt.Sprintf(" %q", p.redact(re.ErrorCode))
	if re.ErrorDescription != "" {
		reason += fmt.Sprintf(" %q", p.redact(re.ErrorDescription))
	}
	if len(reason) > maxReasonLen {
		reason = strings.ToValidUTF8(reason[:maxReasonLen], "")
	}
	return reason
}

// redact removes our own secrets in case the server echoes them back.
func (p *persistingSource) redact(s string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	secrets := []string{p.cfg.ClientSecret}
	if p.last != nil {
		secrets = append(secrets, p.last.AccessToken, p.last.RefreshToken)
	}
	for _, secret := range secrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[redacted]")
		}
	}
	return s
}

// x/oauth2 returns this as a plain error, not a RetrieveError
const errNoRefreshToken = "oauth2: token expired and refresh token is not set"

// loginDead reports whether a refresh failure means only a new login can
// help. A dead grant (invalid_grant, or a 400/401 from a server that does not
// label its errors), a client the server no longer accepts, and an expired
// token with nothing to refresh it all qualify; a token endpoint that is down
// or failing (5xx, network) does not, so the credentials are kept.
func loginDead(err error) bool {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) {
		if re.ErrorCode == "invalid_grant" || clientRejected(re.ErrorCode) {
			return true
		}
		return re.ErrorCode == "" && re.Response != nil && (re.Response.StatusCode == 400 || re.Response.StatusCode == 401)
	}
	return err.Error() == errNoRefreshToken
}

// clientRejected covers a client the server deleted or no longer lets refresh;
// a fresh login registers a new one unless the client is preregistered.
func clientRejected(code string) bool {
	return code == "invalid_client" || code == "unauthorized_client"
}

// AutoLogin starts a login for every upstream without credentials and logs
// the URL to open, repeating whenever a pending login lapses, until ctx ends
// or the upstream is logged in.
func (m *Manager) AutoLogin(ctx context.Context) {
	m.mu.Lock()
	var pending []*entry
	for _, e := range m.entries {
		if e.handler == nil {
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
		m.log.Warn("upstream needs login: open this url in a browser", "upstream", e.up.ID, "url", u, "valid_for", loginTimeout.String())
		select {
		case <-ready:
			return
		case <-ctx.Done():
			return
		case <-time.After(loginTimeout + time.Second):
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
// example to grant scopes added on the provider's side.
func (m *Manager) StartLogin(ctx context.Context, id string) (string, error) {
	m.mu.Lock()
	e, ok := m.entries[id]
	if ok && e.code != nil {
		m.mu.Unlock()
		return "", errors.New("a login is already in progress")
	}
	if ok {
		e.code = make(chan sdkauth.AuthorizationResult, 1)
	}
	m.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("%s: not an oauth upstream", id)
	}

	// the sdk needs the server's 401 challenge to discover its authorization server
	probe, err := http.NewRequestWithContext(ctx, http.MethodPost, e.up.URL, nil)
	if err != nil {
		return "", err
	}
	probe.Header.Set("Content-Type", "application/json")
	probe.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := e.http.Do(probe)
	if err != nil {
		m.clearLogin(e)
		return "", fmt.Errorf("probe %s: %w", e.up.URL, err)
	}
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		resp.Body.Close()
		m.clearLogin(e)
		return "", fmt.Errorf("probe %s: expected 401, got %d", e.up.URL, resp.StatusCode)
	}

	urlCh := make(chan string, 1)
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
			e.loginState = u.Query().Get("state")
			e.loginURL = args.URL
			m.mu.Unlock()
			urlCh <- args.URL
			select {
			case res := <-e.code:
				return &res, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
		NewTokenSource: func(ctx context.Context, cfg *oauth2.Config, tok *oauth2.Token) (oauth2.TokenSource, error) {
			creds := &Credentials{
				ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, Scopes: cfg.Scopes,
				AuthURL: cfg.Endpoint.AuthURL, TokenURL: cfg.Endpoint.TokenURL, AuthStyle: cfg.Endpoint.AuthStyle,
				Token: tok,
			}
			if err := m.store.Save(ctx, id, creds); err != nil {
				return nil, err
			}
			m.recordEvent(id, eventLoggedIn, "")
			return m.persisting(e, cfg, cfg.TokenSource(ctx, tok), tok), nil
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
		m.clearLogin(e)
		return "", err
	}

	loginCtx, cancel := context.WithTimeout(context.Background(), loginTimeout)
	go func() {
		defer cancel()
		defer m.clearLogin(e)
		if err := h.Authorize(loginCtx, probe, resp); err != nil {
			m.log.Error("upstream login failed", "upstream", id, "err", err)
			select {
			case urlCh <- "":
			default:
			}
			return
		}
		m.mu.Lock()
		replaced := e.handler != nil
		e.handler = h
		if !replaced {
			close(e.ready)
		}
		m.mu.Unlock()
		m.log.Info("upstream login complete", "upstream", id, "replaced_existing", replaced)
		if replaced && m.OnLogin != nil {
			m.OnLogin(id)
		}
	}()

	select {
	case u := <-urlCh:
		if u == "" {
			return "", errors.New("authorization could not be started; see log")
		}
		return u, nil
	case <-ctx.Done():
		cancel()
		return "", ctx.Err()
	}
}

func (m *Manager) clearLogin(e *entry) {
	m.mu.Lock()
	e.code, e.loginState, e.loginURL = nil, "", ""
	m.mu.Unlock()
}

// CallbackHandler receives the authorization server's redirect.
func (m *Manager) CallbackHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		state := q.Get("state")
		m.mu.Lock()
		var target *entry
		for _, e := range m.entries {
			if e.code != nil && state != "" && e.loginState == state {
				target = e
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
		fmt.Fprintf(w, "login for %s received, you can close this tab\n", target.up.ID)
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
