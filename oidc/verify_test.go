package oidc

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// stdClaims is an otherwise-valid ID-token payload for the fake provider.
func stdClaims(iss string) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": iss, "sub": "user-1", "aud": "app",
		"exp": float64(now.Add(5 * time.Minute).Unix()),
		"iat": float64(now.Unix()),
	}
}

// verifyFixture starts the fake IdP with every test key published and returns
// a provider pointed at it.
func verifyFixture(t *testing.T, opt idpOptions) (*fakeIdP, *Provider, *keySet) {
	t.Helper()
	f := newFakeIdP(t, opt)
	k := testKeys(t)
	f.addJWK(jwkRSA(&k.rsa1.PublicKey, "k-rsa"))
	f.addJWK(jwkEC(&k.p256.PublicKey, "k-p256"))
	f.addJWK(jwkEC(&k.p384.PublicKey, "k-p384"))
	f.addJWK(jwkEd25519(k.ed.Public().(ed25519.PublicKey), "k-ed"))
	return f, testProvider(f), k
}

func TestVerifyIDTokenAlgorithms(t *testing.T) {
	f, p, k := verifyFixture(t, idpOptions{})
	tests := []struct {
		alg, kid string
		key      any
	}{
		{"RS256", "k-rsa", k.rsa1},
		{"RS384", "k-rsa", k.rsa1},
		{"RS512", "k-rsa", k.rsa1},
		{"PS256", "k-rsa", k.rsa1},
		{"ES256", "k-p256", k.p256},
		{"ES384", "k-p384", k.p384},
		{"EdDSA", "k-ed", k.ed},
	}
	for _, tc := range tests {
		t.Run(tc.alg, func(t *testing.T) {
			tok := signToken(t, tc.alg, tc.key, tc.kid, stdClaims(f.srv.URL))
			claims, err := p.VerifyIDToken(context.Background(), tok, "")
			if err != nil {
				t.Fatalf("%s: %v", tc.alg, err)
			}
			if claims["sub"] != "user-1" {
				t.Errorf("claims not returned: %v", claims)
			}
		})
	}
}

func TestVerifyIDTokenRejects(t *testing.T) {
	f, p, k := verifyFixture(t, idpOptions{})
	good := stdClaims(f.srv.URL)

	// Claims mutated away from validity.
	mutate := func(fn func(map[string]any)) string {
		c := map[string]any{}
		for key, v := range good {
			c[key] = v
		}
		fn(c)
		return signToken(t, "RS256", k.rsa1, "k-rsa", c)
	}

	tests := []struct {
		name string
		tok  string
	}{
		{"empty", ""},
		{"two parts", "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0"},
		{"four parts", signToken(t, "RS256", k.rsa1, "k-rsa", good) + ".AAAA"},
		{"header not base64", "!!!.AAA.AAA"},
		{"claims not json", b64raw([]byte(`{"alg":"RS256","kid":"k-rsa"}`)) + "." + b64raw([]byte("nonsense")) + ".AAAA"},
		{"alg none", unsignedToken(t, map[string]any{"alg": "none", "kid": "k-rsa"}, good)},
		{"alg None", unsignedToken(t, map[string]any{"alg": "None", "kid": "k-rsa"}, good)},
		{"alg NONE", unsignedToken(t, map[string]any{"alg": "NONE", "kid": "k-rsa"}, good)},
		{"missing alg", unsignedToken(t, map[string]any{"kid": "k-rsa"}, good)},
		{"HS256 with client secret", signHS(t, "s3cr3t", good)},
		{"unknown alg RS999", unsignedToken(t, map[string]any{"alg": "RS999", "kid": "k-rsa"}, good)},
		{"no kid in header", func() string {
			tok := signTokenHeader(t, map[string]any{"alg": "RS256"}, k.rsa1, good)
			return tok
		}()},
		{"kid not a string", signTokenHeader(t, map[string]any{"alg": "RS256", "kid": 123}, k.rsa1, good)},
		{"signature from another key", func() string {
			// kid names the published rsa1 key but rsa2 actually signed it.
			hb, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "k-rsa"})
			cb, _ := json.Marshal(good)
			si := b64raw(hb) + "." + b64raw(cb)
			sig, _ := rawSignature("RS256", k.rsa2, si)
			return si + "." + b64raw(sig)
		}()},
		{"wrong issuer", mutate(func(c map[string]any) { c["iss"] = "https://evil.example" })},
		{"aud string mismatch", mutate(func(c map[string]any) { c["aud"] = "other-client" })},
		{"aud missing", func() string { return mutate(func(c map[string]any) { delete(c, "aud") }) }()},
		{"aud list without azp", mutate(func(c map[string]any) { c["aud"] = []string{"other", "app"} })},
		{"aud list wrong azp", mutate(func(c map[string]any) {
			c["aud"] = []string{"other", "app"}
			c["azp"] = "other-client"
		})},
		{"exp missing", mutate(func(c map[string]any) { delete(c, "exp") })},
		{"expired", mutate(func(c map[string]any) { c["exp"] = float64(time.Now().Add(-5 * time.Minute).Unix()) })},
		{"not yet valid", mutate(func(c map[string]any) { c["nbf"] = float64(time.Now().Add(time.Hour).Unix()) })},
		{"issued in the future", mutate(func(c map[string]any) { c["iat"] = float64(time.Now().Add(time.Hour).Unix()) })},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := p.VerifyIDToken(context.Background(), tc.tok, ""); !errors.Is(err, ErrIDToken) {
				t.Fatalf("got %v, want ErrIDToken", err)
			}
		})
	}

	t.Run("nonce mismatch", func(t *testing.T) {
		c := map[string]any{}
		for key, v := range good {
			c[key] = v
		}
		c["nonce"] = "n-1"
		tok := signToken(t, "RS256", k.rsa1, "k-rsa", c)
		if _, err := p.VerifyIDToken(context.Background(), tok, "n-2"); !errors.Is(err, ErrIDToken) {
			t.Fatalf("got %v, want ErrIDToken for a nonce mismatch", err)
		}
		if _, err := p.VerifyIDToken(context.Background(), tok, ""); err != nil {
			t.Fatalf("an empty caller nonce must skip the check, got %v", err)
		}
		if _, err := p.VerifyIDToken(context.Background(), mutate(func(c map[string]any) {}), "n-1"); !errors.Is(err, ErrIDToken) {
			t.Fatalf("missing nonce claim with a caller nonce: got %v, want ErrIDToken", err)
		}
	})
}

func TestVerifyIDTokenAccepts(t *testing.T) {
	f, p, k := verifyFixture(t, idpOptions{})
	good := stdClaims(f.srv.URL)
	mutateSign := func(fn func(map[string]any)) string {
		c := map[string]any{}
		for key, v := range good {
			c[key] = v
		}
		fn(c)
		return signToken(t, "RS256", k.rsa1, "k-rsa", c)
	}

	tests := []struct {
		name  string
		tok   string
		nonce string
	}{
		{"issuer with trailing slash", mutateSign(func(c map[string]any) { c["iss"] = f.srv.URL + "/" }), ""},
		{"single-element aud list without azp", mutateSign(func(c map[string]any) { c["aud"] = []string{"app"} }), ""},
		{"multi aud with matching azp", func() string {
			return mutateSign(func(c map[string]any) {
				c["aud"] = []string{"other", "app"}
				c["azp"] = "app"
			})
		}(), ""},
		{"expired within the 60s leeway", mutateSign(func(c map[string]any) { c["exp"] = float64(time.Now().Add(-30 * time.Second).Unix()) }), ""},
		{"nbf within the 60s leeway", mutateSign(func(c map[string]any) { c["nbf"] = float64(time.Now().Add(30 * time.Second).Unix()) }), ""},
		{"matching nonce", func() string {
			tok := mutateSign(func(c map[string]any) { c["nonce"] = "n-1" })
			return tok
		}(), "n-1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := p.VerifyIDToken(context.Background(), tc.tok, tc.nonce); err != nil {
				t.Fatalf("want acceptance, got %v", err)
			}
		})
	}
}

func TestUnknownKidRefreshIsRateLimited(t *testing.T) {
	f, p, k := verifyFixture(t, idpOptions{})
	// rsa2 is not published: no refetch can know its key.
	tok := signToken(t, "RS256", k.rsa2, "k-rotating", stdClaims(f.srv.URL))

	if _, err := p.VerifyIDToken(context.Background(), tok, ""); !errors.Is(err, ErrIDToken) {
		t.Fatalf("got %v, want ErrIDToken for an unknown kid", err)
	}
	_, afterFirst := f.hitCounts()
	if afterFirst != 2 {
		t.Errorf("first verify: JWKS fetched %d times, want the initial fetch plus one refetch", afterFirst)
	}

	if _, err := p.VerifyIDToken(context.Background(), tok, ""); !errors.Is(err, ErrIDToken) {
		t.Fatalf("second verify: got %v, want ErrIDToken", err)
	}
	_, afterSecond := f.hitCounts()
	if afterSecond != afterFirst {
		t.Errorf("refetch on unknown kid must be rate limited (30s): JWKS fetched again (%d -> %d)", afterFirst, afterSecond)
	}
}

func TestRotatedKeyIsPickedUp(t *testing.T) {
	old := jwksRefreshMinInterval
	jwksRefreshMinInterval = 0 // let the test refresh as often as it likes
	defer func() { jwksRefreshMinInterval = old }()

	f, p, k := verifyFixture(t, idpOptions{})
	tok := signToken(t, "RS256", k.rsa2, "k-new", stdClaims(f.srv.URL))

	if _, err := p.VerifyIDToken(context.Background(), tok, ""); !errors.Is(err, ErrIDToken) {
		t.Fatalf("before rotation: got %v, want ErrIDToken", err)
	}
	f.addJWK(jwkRSA(&k.rsa2.PublicKey, "k-new")) // the IdP publishes its new key
	if _, err := p.VerifyIDToken(context.Background(), tok, ""); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
}

func TestVerifyJWKSErrors(t *testing.T) {
	k := testKeys(t)
	f := newFakeIdP(t, idpOptions{jwksStatus: 500})
	p := testProvider(f)
	tok := signToken(t, "RS256", k.rsa1, "k-rsa", stdClaims(f.srv.URL))

	_, err := p.VerifyIDToken(context.Background(), tok, "")
	if !errors.Is(err, ErrIDToken) {
		t.Fatalf("got %v, want ErrIDToken when JWKS is unavailable", err)
	}
	if strings.Contains(err.Error(), "secret-detail") || !strings.Contains(err.Error(), "500") {
		t.Errorf("error must carry the status but not the body: %v", err)
	}

	noJWKS := newFakeIdP(t, idpOptions{noJWKS: true})
	if _, err := testProvider(noJWKS).VerifyIDToken(context.Background(), tok, ""); !errors.Is(err, ErrIDToken) {
		t.Fatalf("issuer without jwks_uri: got %v, want ErrIDToken", err)
	}
}

func TestVerifiedEmail(t *testing.T) {
	if got, err := VerifiedEmail(map[string]any{"email": "User@Example.COM", "email_verified": true}); err != nil || got != "user@example.com" {
		t.Errorf("got (%q, %v), want user@example.com", got, err)
	}
	if got, err := VerifiedEmail(map[string]any{"email": "a@b.example", "email_verified": "TRUE"}); err != nil || got != "a@b.example" {
		t.Errorf("string \"true\": got (%q, %v)", got, err)
	}
	for _, claims := range []map[string]any{
		{"email_verified": true},                                     // no email
		{"email": "", "email_verified": true},                        // empty email
		{"email": "a@b.example"},                                     // verification unknown
		{"email": "a@b.example", "email_verified": false},            // explicitly unverified
		{"email": "a@b.example", "email_verified": "1"},              // not the string "true"
		{"email": "a@b.example", "email_verified": json.Number("1")}, // some other type
	} {
		if _, err := VerifiedEmail(claims); !errors.Is(err, ErrIDToken) {
			t.Errorf("claims %v: got %v, want an error wrapping ErrIDToken", claims, err)
		}
	}
}

func TestParseJWKRejectsWeakRSA(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	if _, ok := parseJWK(map[string]string{"kty": "RSA", "n": b64(small.N.Bytes()), "e": "AQAB"}); ok {
		t.Error("a 1024-bit RSA key was accepted")
	}
	big5 := make([]byte, 256)
	big5[0] = 0x80
	if _, ok := parseJWK(map[string]string{"kty": "RSA", "n": b64(big5), "e": b64([]byte{1, 0, 0, 0, 1})}); ok {
		t.Error("a 5-byte exponent was accepted")
	}
}

// Real issuers (Authentik, Keycloak, ...) publish x5c as an array and sometimes
// key_ops as a list: the key set must still load, and tokens must verify.
func TestJWKSWithNonStringMembers(t *testing.T) {
	f, p, k := verifyFixture(t, idpOptions{})
	f.mu.Lock()
	for _, jwk := range f.keys {
		jwk["x5c"] = []string{"MIIBcertificate-base64"}
		jwk["key_ops"] = []string{"verify"}
		jwk["x5t#S256"] = "thumbprint"
	}
	f.mu.Unlock()
	tok := signToken(t, "RS256", k.rsa1, "k-rsa", stdClaims(f.srv.URL))
	if _, err := p.VerifyIDToken(context.Background(), tok, ""); err != nil {
		t.Fatalf("a key set with x5c arrays must load: %v", err)
	}
}
