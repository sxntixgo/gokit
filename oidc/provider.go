// Package oidc implements the OpenID Connect authorization-code flow with
// PKCE using only the standard library: discovery, the authorize URL, the
// token exchange (client_secret_basic), userinfo and ID-token verification
// against the issuer's JWKS.
//
// A Provider is configured once and shared; it touches the network lazily and
// caches discovery and JWKS documents for Config.CacheTTL. Everything an app
// must still do itself — routers, sessions, storing users, comparing the
// callback's state parameter to the sealed Flow (use SameState and wrap
// ErrState) — stays outside this package on purpose.
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// maxBodyBytes caps every response body this package reads. Identity
// endpoints answer with small JSON; anything larger is an attack or a bug,
// and we must not buffer it.
const maxBodyBytes = 1 << 20 // 1 MiB

// Sentinel errors for the whole flow, always wrapped with %w so apps can map
// them onto their own error codes with errors.Is. ErrState is the one an app
// raises itself: gokit hands out Flow.State and checks it via SameState, but
// comparing the callback's state query parameter to the sealed Flow happens in
// the handler that reads both.
var (
	ErrDiscovery = errors.New("oidc: discovery failed")
	ErrExchange  = errors.New("oidc: token exchange failed")
	ErrUserinfo  = errors.New("oidc: userinfo request failed")
	ErrIDToken   = errors.New("oidc: invalid id_token")
	ErrState     = errors.New("oidc: state mismatch")
	ErrFlow      = errors.New("oidc: bad login flow")
)

// Config sets up a Provider. Only Issuer, ClientID and RedirectURL are
// required; the zero value of every other field gets its default.
type Config struct {
	Issuer       string        // discovery at Issuer + "/.well-known/openid-configuration" (trailing slash tolerated)
	ClientID     string        //
	ClientSecret string        // sent with HTTP Basic (client_secret_basic); empty for public clients
	RedirectURL  string        // the app's callback URL, registered verbatim at the IdP
	Scopes       []string      // default: openid email profile groups
	HTTPClient   *http.Client  // default: a client with a 10s timeout
	CacheTTL     time.Duration // discovery + JWKS cache; default 1h
}

// Metadata is the part of the discovery document this package uses. Treat the
// value returned by Provider.Metadata as read-only.
type Metadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
}

// Token is the token endpoint's response. IDToken may be empty if the IdP did
// not include one; verify it with Provider.VerifyIDToken before trusting it.
type Token struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

// Flow is one login attempt: everything the app must remember between the
// authorize redirect and the callback. Create it with NewFlow, keep State and
// Nonce secret, hand them to the browser only sealed (SealFlow). The JSON
// tags fix the shape of that sealed value.
type Flow struct {
	State    string    `json:"state"`    // CSRF check: cookie vs. callback query
	Nonce    string    `json:"nonce"`    // replay check: flow vs. id_token nonce claim
	Verifier string    `json:"verifier"` // PKCE code_verifier, never leaves the server
	Next     string    `json:"next"`     // local path to continue at after login (SafeNext-cleaned)
	Created  time.Time `json:"created"`  // for OpenFlow's maxAge
}

// Provider talks to one OIDC issuer. Create it with New; it is safe for
// concurrent use and performs no network I/O until first used.
type Provider struct {
	cfg Config

	// mu guards both caches. It stays held across the fetches that fill them,
	// so a burst of first requests costs one discovery call and one JWKS call.
	mu       sync.Mutex
	meta     *Metadata
	metaAt   time.Time // when meta was fetched; zero = never
	jwks     []jwkKey  // parsed signing keys; nil until the first fetch
	jwksAt   time.Time // when jwks was fetched; zero = never
	kidFetch time.Time // last JWKS refetch caused by an unknown kid
}

// New returns a Provider for cfg, defaults filled in. No network call happens
// until the provider is first used.
func New(cfg Config) *Provider {
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "email", "profile", "groups"} // groups: see ssoconfig defaultScopes
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = time.Hour
	}
	return &Provider{cfg: cfg}
}

// Metadata returns the issuer's endpoints, cached for Config.CacheTTL. The
// document's issuer must equal Config.Issuer (a trailing slash is ignored) and
// it must advertise an authorization and a token endpoint; anything else is an
// error wrapping ErrDiscovery.
func (p *Provider) Metadata(ctx context.Context) (*Metadata, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.metadataLocked(ctx)
}

// metadataLocked does Metadata's work; p.mu must be held.
func (p *Provider) metadataLocked(ctx context.Context) (*Metadata, error) {
	if p.meta != nil && time.Since(p.metaAt) < p.cfg.CacheTTL {
		return p.meta, nil
	}
	docURL := strings.TrimRight(p.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	var m Metadata
	if err := fetchJSON(ctx, p.cfg.HTTPClient, docURL, &m, ErrDiscovery); err != nil {
		return nil, err
	}
	if strings.TrimRight(m.Issuer, "/") != strings.TrimRight(p.cfg.Issuer, "/") {
		return nil, fmt.Errorf("%w: document issuer %q does not match configured issuer %q", ErrDiscovery, m.Issuer, p.cfg.Issuer)
	}
	if m.AuthorizationEndpoint == "" || m.TokenEndpoint == "" {
		return nil, fmt.Errorf("%w: document from %s lacks an authorization or token endpoint", ErrDiscovery, docURL)
	}
	p.meta, p.metaAt = &m, time.Now()
	return p.meta, nil
}

// AuthCodeURL builds the URL to redirect the browser to for flow f. It carries
// response_type=code, the S256 PKCE challenge derived from f.Verifier, state,
// nonce, scope, client_id and redirect_uri. Values in extra are merged in (for
// IdP-specific parameters such as audience or prompt) but may not override
// those protocol fields; nil is fine.
func (p *Provider) AuthCodeURL(ctx context.Context, f Flow, extra url.Values) (string, error) {
	meta, err := p.Metadata(ctx)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(meta.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("%w: authorization endpoint %q is not a valid URL", ErrDiscovery, meta.AuthorizationEndpoint)
	}
	q := u.Query()
	for key, vals := range extra {
		q[key] = append([]string(nil), vals...)
	}
	q.Set("response_type", "code")
	q.Set("client_id", p.cfg.ClientID)
	q.Set("redirect_uri", p.cfg.RedirectURL)
	q.Set("scope", strings.Join(p.cfg.Scopes, " "))
	q.Set("state", f.State)
	q.Set("nonce", f.Nonce)
	q.Set("code_challenge", PKCEChallenge(f.Verifier))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// Exchange trades an authorization code (and the flow's PKCE verifier) for
// tokens. The client authenticates with client_secret_basic: Config.ClientID
// and ClientSecret go in the Authorization header, never in the form body.
// Failures wrap ErrExchange; a non-2xx answer is reported by status only — the
// response body may contain secrets and is never included.
func (p *Provider) Exchange(ctx context.Context, code, verifier string) (*Token, error) {
	meta, err := p.Metadata(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"code_verifier": {verifier},
		"redirect_uri":  {p.cfg.RedirectURL},
		"client_id":     {p.cfg.ClientID},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, meta.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrExchange, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(p.cfg.ClientID, p.cfg.ClientSecret)

	resp, err := p.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: POST %s: %w", ErrExchange, meta.TokenEndpoint, err)
	}
	var tok Token
	if err := decodeResponse(resp, &tok, ErrExchange); err != nil {
		return nil, err
	}
	if tok.AccessToken == "" {
		return nil, fmt.Errorf("%w: response carried no access_token", ErrExchange)
	}
	return &tok, nil
}

// Userinfo fetches the claims the IdP associates with accessToken. Failures
// wrap ErrUserinfo and never quote the response body.
func (p *Provider) Userinfo(ctx context.Context, accessToken string) (map[string]any, error) {
	meta, err := p.Metadata(ctx)
	if err != nil {
		return nil, err
	}
	if meta.UserinfoEndpoint == "" {
		return nil, fmt.Errorf("%w: the issuer advertises no userinfo endpoint", ErrUserinfo)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, meta.UserinfoEndpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUserinfo, err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := p.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: GET %s: %w", ErrUserinfo, meta.UserinfoEndpoint, err)
	}
	var claims map[string]any
	if err := decodeResponse(resp, &claims, ErrUserinfo); err != nil {
		return nil, err
	}
	return claims, nil
}

// fetchJSON GETs rawURL and decodes its JSON body into out. Any problem —
// transport, non-2xx, oversized or undecodable body — returns an error
// wrapping sentinel; response bodies never appear in the message.
func fetchJSON(ctx context.Context, client *http.Client, rawURL string, out any, sentinel error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("%w: %v", sentinel, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: GET %s: %w", sentinel, rawURL, err)
	}
	return decodeResponse(resp, out, sentinel)
}

// decodeResponse closes resp's body and decodes it into out. A non-2xx status
// becomes an error naming only the endpoint and the status — IdP error bodies
// echo secrets and client data back — and the read is capped at maxBodyBytes.
func decodeResponse(resp *http.Response, out any, sentinel error) error {
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%w: %s returned %s", sentinel, resp.Request.URL, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return fmt.Errorf("%w: reading %s: %w", sentinel, resp.Request.URL, err)
	}
	if len(data) > maxBodyBytes {
		return fmt.Errorf("%w: response from %s exceeds the %d byte limit", sentinel, resp.Request.URL, maxBodyBytes)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%w: decoding the response from %s: invalid JSON", sentinel, resp.Request.URL)
	}
	return nil
}
