package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"hash"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// b64raw is the unpadded base64url used for every token, JWK part and cookie.
func b64raw(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// --- fake identity provider ---------------------------------------------------

// idpOptions configures a fakeIdP before it starts; nothing in here is mutated
// afterwards, so handlers can read it without locking.
type idpOptions struct {
	docIssuer      string // discovery doc's issuer; "" mirrors the request URL back
	discStatus     int    // non-zero answers /.well-known/… with this status
	tokenStatus    int    // ditto /token
	userinfoStatus int    // ditto /userinfo
	jwksStatus     int    // ditto /jwks
	noJWKS         bool   // omit jwks_uri from the discovery document
	drop           string // remove this key from the discovery document, e.g. "token_endpoint"
	hugeTokenBody  bool   // /token answers with a JSON body larger than 1 MiB
	authQuery      string // appended to authorization_endpoint, e.g. "?tenant=acme"
	tokenBody      map[string]any
	userinfoClaims map[string]any
}

type fakeIdP struct {
	t   *testing.T
	srv *httptest.Server
	opt idpOptions

	mu        sync.Mutex
	keys      []map[string]any // current JWKS contents (mutable: key rotation)
	discHits  int
	jwksHits  int
	basicUser string // credentials the token endpoint last saw
	basicPass string
	form      url.Values // form the token endpoint last received
	bearer    string     // Authorization header userinfo last saw
}

func newFakeIdP(t *testing.T, opt idpOptions) *fakeIdP {
	t.Helper()
	if opt.tokenBody == nil {
		opt.tokenBody = map[string]any{
			"access_token": "at-1", "id_token": "it-1", "token_type": "Bearer", "expires_in": 3600,
		}
	}
	if opt.userinfoClaims == nil {
		opt.userinfoClaims = map[string]any{"sub": "user-1", "email": "user@example.com"}
	}
	f := &fakeIdP{t: t, opt: opt}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.discHits++
		status, issuer, authQuery, noJWKS := f.opt.discStatus, f.opt.docIssuer, f.opt.authQuery, f.opt.noJWKS
		drop := f.opt.drop
		f.mu.Unlock()
		if status != 0 && status != http.StatusOK {
			writeSecretError(w, status)
			return
		}
		base := "http://" + r.Host // equals srv.URL: httptest serves plain HTTP on loopback
		if issuer == "" {
			issuer = base
		}
		doc := map[string]any{
			"issuer":                 issuer,
			"authorization_endpoint": base + "/authorize" + authQuery,
			"token_endpoint":         base + "/token",
			"userinfo_endpoint":      base + "/userinfo",
			"end_session_endpoint":   base + "/logout",
		}
		if !noJWKS {
			doc["jwks_uri"] = base + "/jwks"
		}
		if drop != "" {
			delete(doc, drop)
		}
		writeJSON(w, doc)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		f.basicUser, f.basicPass, f.form = "", "", r.PostForm
		if u, p, ok := r.BasicAuth(); ok {
			f.basicUser, f.basicPass = u, p
		}
		status, body := f.opt.tokenStatus, f.opt.tokenBody
		huge := f.opt.hugeTokenBody
		f.mu.Unlock()
		if status != 0 && status != http.StatusOK {
			writeSecretError(w, status)
			return
		}
		if huge { // valid JSON, but past the 1 MiB read limit
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"` + strings.Repeat("a", 1300*1024) + `"}`))
			return
		}
		writeJSON(w, body)
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.bearer = r.Header.Get("Authorization")
		status, claims := f.opt.userinfoStatus, f.opt.userinfoClaims
		f.mu.Unlock()
		if status != 0 && status != http.StatusOK {
			writeSecretError(w, status)
			return
		}
		writeJSON(w, claims)
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		f.jwksHits++
		status := f.opt.jwksStatus
		keys := append([]map[string]any(nil), f.keys...)
		f.mu.Unlock()
		if status != 0 && status != http.StatusOK {
			writeSecretError(w, status)
			return
		}
		writeJSON(w, map[string]any{"keys": keys})
	})

	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// writeSecretError answers with a body whose contents must never surface in an
// error message (token endpoints echo secrets into their error responses).
func writeSecretError(w http.ResponseWriter, status int) {
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"server_error","error_description":"secret-detail-do-not-log"}`))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// addJWK publishes one more signing key (simulates IdP key rotation).
func (f *fakeIdP) addJWK(jwk map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys = append(f.keys, jwk)
}

func (f *fakeIdP) hitCounts() (disc, jwks int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.discHits, f.jwksHits
}

func (f *fakeIdP) tokenRequest() (user, pass string, form url.Values) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.basicUser, f.basicPass, f.form
}

func (f *fakeIdP) userinfoAuth() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bearer
}

// testProvider is a Provider pointed at the fake, as an app would configure it.
func testProvider(f *fakeIdP) *Provider {
	return New(Config{
		Issuer:       f.srv.URL,
		ClientID:     "app",
		ClientSecret: "s3cr3t",
		RedirectURL:  "https://app.example.com/cb",
	})
}

// --- key and JWT helpers -------------------------------------------------------

type keySet struct {
	rsa1, rsa2 *rsa.PrivateKey // rsa2 signs tokens no published JWKS can verify
	p256       *ecdsa.PrivateKey
	p384       *ecdsa.PrivateKey
	ed         ed25519.PrivateKey
}

var (
	keysOnce   sync.Once
	testKeySet *keySet
)

func testKeys(t *testing.T) *keySet {
	t.Helper()
	keysOnce.Do(func() {
		var err error
		testKeySet = &keySet{}
		if testKeySet.rsa1, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			t.Fatal(err)
		}
		if testKeySet.rsa2, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			t.Fatal(err)
		}
		if testKeySet.p256, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			t.Fatal(err)
		}
		if testKeySet.p384, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
			t.Fatal(err)
		}
		_, testKeySet.ed, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
	})
	return testKeySet
}

func jwkRSA(pub *rsa.PublicKey, kid string) map[string]any {
	return map[string]any{
		"kty": "RSA", "kid": kid, "use": "sig",
		"n": b64raw(pub.N.Bytes()),
		"e": b64raw(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func jwkEC(pub *ecdsa.PublicKey, kid string) map[string]any {
	crv := "P-256"
	if pub.Curve == elliptic.P384() {
		crv = "P-384"
	}
	n := (pub.Curve.Params().BitSize + 7) / 8
	return map[string]any{
		"kty": "EC", "kid": kid, "use": "sig", "crv": crv,
		"x": b64raw(leftPad(pub.X.Bytes(), n)),
		"y": b64raw(leftPad(pub.Y.Bytes(), n)),
	}
}

func jwkEd25519(pub ed25519.PublicKey, kid string) map[string]any {
	return map[string]any{"kty": "OKP", "kid": kid, "use": "sig", "crv": "Ed25519", "x": b64raw(pub)}
}

func leftPad(b []byte, n int) []byte {
	if len(b) >= n {
		return b
	}
	out := make([]byte, n)
	copy(out[n-len(b):], b)
	return out
}

// signToken builds and signs a JWS with the given algorithm and kid.
func signToken(t *testing.T, alg string, key any, kid string, claims map[string]any) string {
	t.Helper()
	hdr := map[string]any{"alg": alg}
	if kid != "" {
		hdr["kid"] = kid
	}
	return signTokenHeader(t, hdr, key, claims)
}

// signTokenHeader signs with a fully custom header (for missing or wrong-typed kid).
func signTokenHeader(t *testing.T, hdr map[string]any, key any, claims map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(hdr)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := b64raw(hb) + "." + b64raw(cb)
	alg, _ := hdr["alg"].(string)
	sig, ok := rawSignature(alg, key, signingInput)
	if !ok {
		t.Fatalf("cannot sign with alg %q", alg)
	}
	return signingInput + "." + b64raw(sig)
}

// rawSignature signs the input; the second result is false for unknown algs.
func rawSignature(alg string, key any, signingInput string) ([]byte, bool) {
	var h hash.Hash
	switch alg {
	case "RS256", "PS256":
		h = sha256.New()
	case "RS384", "ES384":
		h = sha512.New384()
	case "RS512":
		h = sha512.New()
	case "ES256":
		h = sha256.New()
	case "EdDSA":
		k, ok := key.(ed25519.PrivateKey)
		if !ok {
			return nil, false
		}
		return ed25519.Sign(k, []byte(signingInput)), true
	default:
		return nil, false
	}
	h.Write([]byte(signingInput))
	sum := h.Sum(nil)
	switch alg {
	case "RS256", "RS384", "RS512":
		k, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, false
		}
		sig, err := rsa.SignPKCS1v15(rand.Reader, k, hashIDFor(alg), sum)
		return sig, err == nil
	case "PS256":
		k, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, false
		}
		sig, err := rsa.SignPSS(rand.Reader, k, crypto.SHA256, sum, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		return sig, err == nil
	case "ES256", "ES384":
		k, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, false
		}
		r, s, err := ecdsa.Sign(rand.Reader, k, sum)
		if err != nil {
			return nil, false
		}
		n := (k.Curve.Params().BitSize + 7) / 8
		return append(leftPad(r.Bytes(), n), leftPad(s.Bytes(), n)...), true
	}
	return nil, false
}

func hashIDFor(alg string) crypto.Hash {
	switch alg {
	case "RS384":
		return crypto.SHA384
	case "RS512":
		return crypto.SHA512
	default:
		return crypto.SHA256
	}
}

// signHS builds an HS256 token keyed by secret — the attack these checks must refuse.
func signHS(t *testing.T, secret string, claims map[string]any) string {
	t.Helper()
	hb, _ := json.Marshal(map[string]any{"alg": "HS256", "kid": "k1"})
	cb, _ := json.Marshal(claims)
	si := b64raw(hb) + "." + b64raw(cb)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(si))
	return si + "." + b64raw(mac.Sum(nil))
}

// unsignedToken assembles a JWS whose signature is not produced by any key —
// for alg "none" and other headers that must fail before or without signing.
func unsignedToken(t *testing.T, hdr, claims map[string]any) string {
	t.Helper()
	hb, _ := json.Marshal(hdr)
	cb, _ := json.Marshal(claims)
	return b64raw(hb) + "." + b64raw(cb) + "."
}
