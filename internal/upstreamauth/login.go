package upstreamauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"

	"github.com/jegork/rusty-gateway/internal/supervisor"
)

// login is one completed authorization, whether loaded at startup or just
// made in a browser. Its pointer is its identity: only the login an entry
// currently holds may change the stored credentials.
type login struct {
	m      *Manager
	e      *entry
	cfg    *oauth2.Config
	scopes sdkauth.OAuthHandler // handles 403 challenges

	// held across a refresh, so a rotating refresh token is spent once.
	// lock order: login.mu before Manager.mu
	mu      sync.Mutex
	tok     *oauth2.Token
	unsaved bool
	dead    error // set once the login is given up
	// the token was renewed because of a 401 and has not been accepted yet
	renewed atomic.Bool
}

var (
	_ sdkauth.OAuthHandler        = (*login)(nil)
	_ supervisor.ResponseObserver = (*login)(nil)
)

func (m *Manager) newLogin(e *entry, creds *Credentials) *login {
	l := &login{m: m, e: e, cfg: creds.config(), tok: creds.Token}
	h, err := sdkauth.NewAuthorizationCodeHandler(&sdkauth.AuthorizationCodeHandlerConfig{
		PreregisteredClient: &oauthex.ClientCredentials{ClientID: creds.ClientID},
		RedirectURL:         m.publicURL + CallbackPath,
		AuthorizationCodeFetcher: func(context.Context, *sdkauth.AuthorizationArgs) (*sdkauth.AuthorizationResult, error) {
			m.invalidate(l, "upstream demanded more scopes (HTTP 403 insufficient_scope)")
			return nil, ErrLoginRequired
		},
		Client: e.http,
	})
	if err != nil {
		// config is static, so this is a programming error
		panic(err)
	}
	l.scopes = h
	return l
}

func (l *login) TokenSource(context.Context) (oauth2.TokenSource, error) { return l, nil }

func (l *login) Token() (*oauth2.Token, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dead != nil {
		return nil, l.dead
	}
	if !l.tok.Valid() {
		if err := l.refresh(""); err != nil {
			return nil, err
		}
	}
	l.save()
	return l.tok, nil
}

// Authorize answers a 401 by renewing the token once; the sdk then retries
// the request. A 403 is left to the sdk: it gives up the login when more
// scopes are demanded, since a refresh cannot grant those.
func (l *login) Authorize(ctx context.Context, req *http.Request, resp *http.Response) error {
	if resp.StatusCode != http.StatusUnauthorized {
		return l.scopes.Authorize(ctx, req, resp)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dead != nil {
		return l.dead
	}
	if !l.sentCurrent(req) {
		return nil // renewed since the request was sent
	}
	if l.tok.RefreshToken == "" {
		return l.giveUp("upstream answered 401 and refresh token is not set")
	}
	if err := l.refresh("upstream answered 401; "); err != nil {
		return err
	}
	l.renewed.Store(true)
	l.save()
	return nil
}

// ObserveResponse implements supervisor.ResponseObserver. The sdk does not
// report the answer to a retried request, which decides about a renewed token.
func (l *login) ObserveResponse(req *http.Request, resp *http.Response) {
	if !l.renewed.Load() {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dead != nil || !l.sentCurrent(req) {
		return
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		l.giveUp("upstream answered 401 to a freshly refreshed token")
	case resp.StatusCode/100 == 2:
		l.renewed.Store(false)
	}
}

func (l *login) sentCurrent(req *http.Request) bool {
	return req.Header.Get("Authorization") == "Bearer "+l.tok.AccessToken
}

// refresh replaces the token whether or not it has expired. why prefixes the
// reason recorded if the refresh is refused.
func (l *login) refresh(why string) error {
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, l.e.http)
	tok, err := l.cfg.TokenSource(ctx, &oauth2.Token{RefreshToken: l.tok.RefreshToken}).Token()
	if err == nil {
		l.tok, l.unsaved = tok, true
		return nil
	}
	if !loginDead(err) {
		return err
	}
	reason := why + l.refusalReason(err)
	var re *oauth2.RetrieveError
	if errors.As(err, &re) && clientRejected(re.ErrorCode) && l.e.up.Preregistered != nil {
		l.m.log.Error("authorization server rejected the configured client; check oauth_client_id and oauth_client_secret_env",
			"upstream", l.e.up.ID, "client_id", l.cfg.ClientID, "reason", reason)
	}
	return l.giveUp(reason)
}

func (l *login) giveUp(reason string) error {
	l.dead = fmt.Errorf("%w: %s", ErrLoginRequired, reason)
	l.m.invalidate(l, reason)
	return l.dead
}

// save writes a renewed token; after a failure the next use tries again.
func (l *login) save() {
	if !l.unsaved {
		return
	}
	if err := l.m.saveRenewed(l); err != nil {
		l.m.log.Error("saving refreshed upstream token", "upstream", l.e.up.ID, "err", err)
		return
	}
	l.unsaved = false
}

// refusalReason describes an error that loginDead accepted. It never uses
// RetrieveError.Error(), which can carry the raw response body.
func (l *login) refusalReason(err error) string {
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
	reason += fmt.Sprintf(" %q", l.redact(re.ErrorCode))
	if re.ErrorDescription != "" {
		reason += fmt.Sprintf(" %q", l.redact(re.ErrorDescription))
	}
	if len(reason) > maxReasonLen {
		reason = strings.ToValidUTF8(reason[:maxReasonLen], "")
	}
	return reason
}

// redact removes our own secrets in case the server echoes them back.
func (l *login) redact(s string) string {
	for _, secret := range []string{l.cfg.ClientSecret, l.tok.AccessToken, l.tok.RefreshToken} {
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
