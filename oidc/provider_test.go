package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMetadata(t *testing.T) {
	f := newFakeIdP(t, idpOptions{})
	p := testProvider(f)

	meta, err := p.Metadata(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	base := f.srv.URL
	if meta.Issuer != base ||
		meta.AuthorizationEndpoint != base+"/authorize" ||
		meta.TokenEndpoint != base+"/token" ||
		meta.UserinfoEndpoint != base+"/userinfo" ||
		meta.JWKSURI != base+"/jwks" ||
		meta.EndSessionEndpoint != base+"/logout" {
		t.Errorf("unexpected metadata: %+v", meta)
	}

	// The second call must come from the cache, not the network.
	if _, err := p.Metadata(context.Background()); err != nil {
		t.Fatal(err)
	}
	if disc, _ := f.hitCounts(); disc != 1 {
		t.Errorf("discovery fetched %d times, want 1 (CacheTTL)", disc)
	}
}

func TestMetadataTrailingSlashIssuer(t *testing.T) {
	f := newFakeIdP(t, idpOptions{})
	cfg := Config{
		Issuer:      f.srv.URL + "/", // the configured issuer may carry a trailing slash
		ClientID:    "app",
		RedirectURL: "https://app.example.com/cb",
	}
	if _, err := New(cfg).Metadata(context.Background()); err != nil {
		t.Fatalf("trailing slash must be ignored when comparing issuers: %v", err)
	}
}

func TestMetadataIssuerMismatch(t *testing.T) {
	f := newFakeIdP(t, idpOptions{docIssuer: "https://other.example"})
	_, err := testProvider(f).Metadata(context.Background())
	if !errors.Is(err, ErrDiscovery) {
		t.Fatalf("got %v, want ErrDiscovery", err)
	}
	if !strings.Contains(err.Error(), "issuer") {
		t.Errorf("the error must say the issuer did not match: %v", err)
	}
}

func TestMetadataRequiresAuthAndTokenEndpoints(t *testing.T) {
	for _, key := range []string{"authorization_endpoint", "token_endpoint"} {
		f := newFakeIdP(t, idpOptions{drop: key})
		if _, err := testProvider(f).Metadata(context.Background()); !errors.Is(err, ErrDiscovery) {
			t.Errorf("document without %s: got %v, want ErrDiscovery", key, err)
		}
	}
	// The optional endpoints may be absent.
	f := newFakeIdP(t, idpOptions{noJWKS: true})
	meta, err := testProvider(f).Metadata(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if meta.JWKSURI != "" {
		t.Errorf("JWKSURI: got %q, want empty", meta.JWKSURI)
	}
}

func TestMetadataErrorsNeverLeakTheBody(t *testing.T) {
	f := newFakeIdP(t, idpOptions{discStatus: http.StatusInternalServerError})
	_, err := testProvider(f).Metadata(context.Background())
	if !errors.Is(err, ErrDiscovery) {
		t.Fatalf("got %v, want ErrDiscovery", err)
	}
	if strings.Contains(err.Error(), "secret-detail") {
		t.Errorf("the response body must never reach the error: %v", err)
	}
	if !strings.Contains(err.Error(), "500") {
		t.Errorf("the status belongs in the message: %v", err)
	}
}

func TestMetadataTransportError(t *testing.T) {
	f := newFakeIdP(t, idpOptions{})
	url := f.srv.URL
	f.srv.Close() // nothing listens anymore
	if _, err := New(Config{Issuer: url, ClientID: "app"}).Metadata(context.Background()); !errors.Is(err, ErrDiscovery) {
		t.Fatalf("got %v, want ErrDiscovery", err)
	}
}

func TestMetadataConcurrentFirstUse(t *testing.T) {
	f := newFakeIdP(t, idpOptions{})
	p := testProvider(f)

	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = p.Metadata(context.Background())
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d: %v", i, err)
		}
	}
	if disc, _ := f.hitCounts(); disc != 1 {
		t.Errorf("discovery fetched %d times under concurrency, want 1", disc)
	}
}

func TestAuthCodeURL(t *testing.T) {
	f := newFakeIdP(t, idpOptions{authQuery: "?tenant=acme"})
	p := testProvider(f)
	flow := Flow{State: "st-1", Nonce: "no-1", Verifier: "dXZlci10aGVyZS1hbmQtYWJvdmU"}

	raw, err := p.AuthCodeURL(context.Background(), flow, url.Values{"tenant": {"acme"}, "prompt": {"consent"}})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("not a valid URL %q: %v", raw, err)
	}
	if u.Path != "/authorize" {
		t.Errorf("path: got %q, want /authorize (existing query must survive)", u.Path)
	}
	q := u.Query()
	want := map[string]string{
		"response_type":         "code",
		"client_id":             "app",
		"redirect_uri":          "https://app.example.com/cb",
		"scope":                 "openid email profile groups",
		"state":                 flow.State,
		"nonce":                 flow.Nonce,
		"code_challenge":        PKCEChallenge(flow.Verifier),
		"code_challenge_method": "S256",
		"prompt":                "consent",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s: got %q, want %q", k, q.Get(k), v)
		}
	}

	// Custom scopes replace the default set.
	p2 := New(Config{Issuer: f.srv.URL, ClientID: "app", RedirectURL: "https://app.example.com/cb", Scopes: []string{"openid", "email"}})
	raw, err = p2.AuthCodeURL(context.Background(), flow, nil)
	if err != nil {
		t.Fatal(err)
	}
	u, _ = url.Parse(raw)
	if got := u.Query().Get("scope"); got != "openid email" {
		t.Errorf("custom scope: got %q", got)
	}
}

func TestExchange(t *testing.T) {
	f := newFakeIdP(t, idpOptions{tokenBody: map[string]any{
		"access_token": "at-1", "id_token": "it-1", "token_type": "Bearer", "expires_in": 3600,
	}})
	p := testProvider(f)

	tok, err := p.Exchange(context.Background(), "code-9", "verifier-9")
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "at-1" || tok.IDToken != "it-1" || tok.TokenType != "Bearer" || tok.ExpiresIn != 3600 {
		t.Errorf("unexpected token: %+v", tok)
	}

	user, pass, form := f.tokenRequest()
	if user != "app" || pass != "s3cr3t" {
		t.Errorf("client_secret_basic: got user %q, want app/s3cr3t", user)
	}
	if form.Get("grant_type") != "authorization_code" || form.Get("code") != "code-9" ||
		form.Get("code_verifier") != "verifier-9" || form.Get("redirect_uri") != "https://app.example.com/cb" ||
		form.Get("client_id") != "app" {
		t.Errorf("token request form: %v", form)
	}
	if form.Get("client_secret") != "" {
		t.Error("the secret must go in the Basic header, not the form body")
	}
}

func TestExchangeErrors(t *testing.T) {
	t.Run("status without body", func(t *testing.T) {
		f := newFakeIdP(t, idpOptions{tokenStatus: http.StatusBadRequest})
		_, err := testProvider(f).Exchange(context.Background(), "c", "v")
		if !errors.Is(err, ErrExchange) {
			t.Fatalf("got %v, want ErrExchange", err)
		}
		if strings.Contains(err.Error(), "secret-detail") {
			t.Errorf("the response body must never reach the error: %v", err)
		}
		if !strings.Contains(err.Error(), "400") {
			t.Errorf("the status belongs in the message: %v", err)
		}
	})
	t.Run("no access token", func(t *testing.T) {
		f := newFakeIdP(t, idpOptions{tokenBody: map[string]any{"id_token": "it-1"}})
		if _, err := testProvider(f).Exchange(context.Background(), "c", "v"); !errors.Is(err, ErrExchange) {
			t.Fatalf("got %v, want ErrExchange for a response without access_token", err)
		}
	})
	t.Run("oversized body is refused", func(t *testing.T) {
		f := newFakeIdP(t, idpOptions{hugeTokenBody: true})
		if _, err := testProvider(f).Exchange(context.Background(), "c", "v"); !errors.Is(err, ErrExchange) {
			t.Fatalf("got %v, want ErrExchange for a body past the 1 MiB limit", err)
		}
	})
}

func TestUserinfo(t *testing.T) {
	f := newFakeIdP(t, idpOptions{userinfoClaims: map[string]any{"sub": "user-1", "email": "user@example.com"}})
	claims, err := testProvider(f).Userinfo(context.Background(), "at-1")
	if err != nil {
		t.Fatal(err)
	}
	if claims["sub"] != "user-1" || claims["email"] != "user@example.com" {
		t.Errorf("unexpected claims: %v", claims)
	}
	if got := f.userinfoAuth(); got != "Bearer at-1" {
		t.Errorf("Authorization: got %q, want Bearer at-1", got)
	}

	bad := newFakeIdP(t, idpOptions{userinfoStatus: http.StatusUnauthorized})
	_, err = testProvider(bad).Userinfo(context.Background(), "at-1")
	if !errors.Is(err, ErrUserinfo) {
		t.Fatalf("got %v, want ErrUserinfo", err)
	}
	if strings.Contains(err.Error(), "secret-detail") || !strings.Contains(err.Error(), "401") {
		t.Errorf("error must carry the status but not the body: %v", err)
	}
}

func TestNewDefaults(t *testing.T) {
	p := New(Config{Issuer: "https://idp.example"})
	if p.cfg.HTTPClient == nil || p.cfg.HTTPClient.Timeout != 10*time.Second {
		t.Error("HTTPClient must default to a 10s timeout")
	}
	if strings.Join(p.cfg.Scopes, " ") != "openid email profile groups" {
		t.Errorf("default scopes: got %v", p.cfg.Scopes)
	}
	if p.cfg.CacheTTL != time.Hour {
		t.Errorf("default CacheTTL: got %v, want 1h", p.cfg.CacheTTL)
	}
}
