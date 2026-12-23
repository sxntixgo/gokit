package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// clockLeeway is how much clock skew we tolerate on exp, iat and nbf.
const clockLeeway = 60 * time.Second

// allowedAlgs is the signature-algorithm allowlist for id_tokens: RS*, PS256,
// ES256/384 and EdDSA. Anything else — "none" in any casing, every HS* (whose
// key would be the client secret, which anyone can "verify" with the wrong
// algorithm) or unknown numbers — is rejected before it is ever signed with.
var allowedAlgs = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"PS256": true,
	"ES256": true, "ES384": true,
	"EdDSA": true,
}

// jwksRefreshMinInterval rate-limits the extra JWKS fetch an unknown kid may
// trigger, so a flood of forged tokens cannot turn into a flood of requests.
// A package variable so tests can wait it out without sleeping.
var jwksRefreshMinInterval = 30 * time.Second

// jwkKey is one parsed signing key from the issuer's JWKS.
type jwkKey struct {
	kid string
	pub any // *rsa.PublicKey, *ecdsa.PublicKey or ed25519.PublicKey
}

// VerifyIDToken checks a raw id_token from the token endpoint and returns its
// claims. It requires three base64url parts; an allowed RS/PS/ES/EdDSA "alg"
// and a string kid in the header; a signature that verifies under the JWKS key
// with that kid; iss equal to Config.Issuer (trailing slash ignored); aud
// containing ClientID (when it lists several audiences, azp must also equal
// ClientID); a non-expired exp; iat/nbf within 60s of now when present; and —
// when nonce is not "" — a matching nonce claim, compared in constant time.
// Every rejection wraps ErrIDToken (a failed JWKS/discovery fetch keeps its
// own sentinel). Key rotation: an unknown kid refetches the JWKS once, at most
// every 30s.
func (p *Provider) VerifyIDToken(ctx context.Context, raw, nonce string) (map[string]any, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, fmt.Errorf("%w: expected three base64url parts separated by dots", ErrIDToken)
	}

	headerData, err := decodeSegment(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header is not valid base64url", ErrIDToken)
	}
	var header map[string]any
	if err := json.Unmarshal(headerData, &header); err != nil {
		return nil, fmt.Errorf("%w: header is not a JSON object", ErrIDToken)
	}
	alg, _ := header["alg"].(string)
	if !allowedAlgs[alg] {
		return nil, fmt.Errorf("%w: signature algorithm %q is not accepted (RS/PS/ES/EdDSA only)", ErrIDToken, alg)
	}
	kid, ok := header["kid"].(string)
	if !ok || kid == "" {
		return nil, fmt.Errorf("%w: the header must name a string kid", ErrIDToken)
	}

	claimsData, err := decodeSegment(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: claims are not valid base64url", ErrIDToken)
	}
	var claims map[string]any
	if err := json.Unmarshal(claimsData, &claims); err != nil {
		return nil, fmt.Errorf("%w: claims are not a JSON object", ErrIDToken)
	}
	sig, err := decodeSegment(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature is not valid base64url", ErrIDToken)
	}

	pub, err := p.signingKey(ctx, kid)
	if err != nil {
		return nil, err // wraps ErrIDToken, or ErrDiscovery if the issuer itself is unreachable
	}
	if err := verifySignature(alg, pub, parts[0]+"."+parts[1], sig); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIDToken, err)
	}

	iss, _ := claims["iss"].(string)
	if strings.TrimRight(iss, "/") != strings.TrimRight(p.cfg.Issuer, "/") {
		return nil, fmt.Errorf("%w: issuer %q does not match the configured %q", ErrIDToken, iss, p.cfg.Issuer)
	}

	aud := audienceOf(claims)
	if len(aud) == 0 {
		return nil, fmt.Errorf("%w: no aud claim", ErrIDToken)
	}
	found := false
	for _, a := range aud {
		if a == p.cfg.ClientID {
			found = true
		}
	}
	if !found {
		return nil, fmt.Errorf("%w: audience %q does not include this client", ErrIDToken, strings.Join(aud, ","))
	}
	if len(aud) > 1 { // a multi-audience token must name us as its authorized party
		if azp, _ := claims["azp"].(string); azp != p.cfg.ClientID {
			return nil, fmt.Errorf("%w: %d audiences but azp=%q, want %q", ErrIDToken, len(aud), azp, p.cfg.ClientID)
		}
	}

	now := time.Now()
	exp, ok := claimTime(claims, "exp")
	if !ok {
		return nil, fmt.Errorf("%w: no numeric exp claim", ErrIDToken)
	}
	if exp.Add(clockLeeway).Before(now) {
		return nil, fmt.Errorf("%w: expired at %s", ErrIDToken, exp.UTC().Format(time.RFC3339))
	}
	if iat, ok := claimTime(claims, "iat"); ok && iat.After(now.Add(clockLeeway)) {
		return nil, fmt.Errorf("%w: issued in the future (%s)", ErrIDToken, iat.UTC().Format(time.RFC3339))
	}
	if nbf, ok := claimTime(claims, "nbf"); ok && nbf.After(now.Add(clockLeeway)) {
		return nil, fmt.Errorf("%w: not valid before %s", ErrIDToken, nbf.UTC().Format(time.RFC3339))
	}

	if nonce != "" { // only when the caller knows which flow this token answers for
		if claimNonce, _ := claims["nonce"].(string); !SameState(claimNonce, nonce) {
			return nil, fmt.Errorf("%w: nonce claim does not match the login flow", ErrIDToken)
		}
	}

	return claims, nil
}

// VerifiedEmail returns the lower-cased email claim of verified id_token or
// userinfo claims. It errors (wrapping ErrIDToken) when email is absent or
// empty, or email_verified is neither true nor the string "true" — an unknown
// verification state counts as unverified.
func VerifiedEmail(claims map[string]any) (string, error) {
	email, _ := claims["email"].(string)
	if email == "" {
		return "", fmt.Errorf("%w: no email claim", ErrIDToken)
	}
	verified := false
	switch v := claims["email_verified"].(type) {
	case bool:
		verified = v
	case string:
		verified = strings.EqualFold(v, "true") // some IdPs send the string "true"
	}
	if !verified { // absent or any other shape counts as unverified
		return "", fmt.Errorf("%w: email %q is not marked verified", ErrIDToken, email)
	}
	return strings.ToLower(email), nil
}

// decodeSegment decodes one base64url part of a JWS.
func decodeSegment(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

// signingKey returns the issuer's public key for kid, fetching and caching the
// JWKS as needed. An unknown kid refetches once, never more often than
// jwksRefreshMinInterval; everything else is served from the cache until
// Config.CacheTTL passes.
func (p *Provider) signingKey(ctx context.Context, kid string) (any, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.jwks == nil || time.Since(p.jwksAt) >= p.cfg.CacheTTL {
		if err := p.fetchJWKSLocked(ctx); err != nil {
			return nil, err
		}
	}
	if key := findKey(p.jwks, kid); key != nil {
		return key.pub, nil
	}
	if !p.kidFetch.IsZero() && time.Since(p.kidFetch) < jwksRefreshMinInterval {
		return nil, fmt.Errorf("%w: the issuer does not publish a key with kid %q", ErrIDToken, kid)
	}
	p.kidFetch = time.Now()
	if err := p.fetchJWKSLocked(ctx); err != nil {
		return nil, err
	}
	if key := findKey(p.jwks, kid); key != nil {
		return key.pub, nil
	}
	return nil, fmt.Errorf("%w: the issuer does not publish a key with kid %q", ErrIDToken, kid)
}

// fetchJWKSLocked downloads and parses the JWKS; p.mu must be held. Endpoint
// problems wrap ErrIDToken — verification cannot proceed without keys — while
// discovery failures keep theirs (ErrDiscovery).
func (p *Provider) fetchJWKSLocked(ctx context.Context) error {
	meta, err := p.metadataLocked(ctx)
	if err != nil {
		return err
	}
	if meta.JWKSURI == "" {
		return fmt.Errorf("%w: the issuer advertises no jwks_uri", ErrIDToken)
	}
	// Members are decoded loosely: real issuers add non-string members (x5c is an
	// array of certificates, for one), and a key set must not fail on those.
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := fetchJSON(ctx, p.cfg.HTTPClient, meta.JWKSURI, &doc, ErrIDToken); err != nil {
		return err
	}
	keys := make([]jwkKey, 0, len(doc.Keys))
	for _, member := range doc.Keys {
		raw := stringMembers(member)
		kid := raw["kid"]
		if kid == "" {
			continue
		}
		pub, ok := parseJWK(raw)
		if !ok { // an unusable or unknown key type simply cannot verify anything: skip it
			continue
		}
		keys = append(keys, jwkKey{kid: kid, pub: pub})
	}
	p.jwks, p.jwksAt = keys, time.Now()
	return nil
}

// findKey looks up kid in a parsed JWKS.
func findKey(keys []jwkKey, kid string) *jwkKey {
	for i := range keys {
		if keys[i].kid == kid {
			return &keys[i]
		}
	}
	return nil
}

// parseJWK turns a JWKS entry into an RSA, EC (P-256/P-384) or Ed25519 public
// key; ok is false for anything malformed or of another type.
func parseJWK(j map[string]string) (pub any, ok bool) {
	switch j["kty"] {
	case "RSA":
		nb, err1 := decodeSegment(j["n"])
		eb, err2 := decodeSegment(j["e"])
		if err1 != nil || err2 != nil || len(nb) < 256 || len(eb) == 0 || len(eb) > 4 { // RSA >= 2048 bits; e fits in 32 bits
			return nil, false
		}
		e := 0
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		if e <= 0 {
			return nil, false
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}, true
	case "EC":
		var curve elliptic.Curve
		switch j["crv"] {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		default:
			return nil, false
		}
		xb, err1 := decodeSegment(j["x"])
		yb, err2 := decodeSegment(j["y"])
		if err1 != nil || err2 != nil || len(xb) == 0 || len(yb) == 0 {
			return nil, false
		}
		return &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}, true
	case "OKP":
		if j["crv"] != "Ed25519" {
			return nil, false
		}
		xb, err := decodeSegment(j["x"])
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return nil, false
		}
		return ed25519.PublicKey(xb), true
	}
	return nil, false
}

// verifySignature checks the JWS signature over signingInput under the key the
// kid named. The algorithm was already allowlisted, so pub's type must match.
func verifySignature(alg string, pub any, signingInput string, sig []byte) error {
	switch alg {
	case "RS256", "RS384", "RS512":
		key, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("kid names a key that is not RSA")
		}
		h, sum := digestFor(alg, signingInput)
		if err := rsa.VerifyPKCS1v15(key, h, sum, sig); err != nil {
			return errors.New("the signature does not verify")
		}
		return nil
	case "PS256":
		key, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("kid names a key that is not RSA")
		}
		_, sum := digestFor(alg, signingInput)
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
		if err := rsa.VerifyPSS(key, crypto.SHA256, sum, sig, opts); err != nil {
			return errors.New("the signature does not verify")
		}
		return nil
	case "ES256", "ES384":
		key, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("kid names a key that is not EC")
		}
		if want := esCurve(alg); key.Curve != want {
			return fmt.Errorf("%s needs a %s key", alg, want.Params().Name)
		}
		n := (key.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*n {
			return errors.New("the signature has the wrong size for the key")
		}
		_, sum := digestFor(alg, signingInput)
		r := new(big.Int).SetBytes(sig[:n])
		s := new(big.Int).SetBytes(sig[n:])
		if !ecdsa.Verify(key, sum, r, s) {
			return errors.New("the signature does not verify")
		}
		return nil
	case "EdDSA":
		key, ok := pub.(ed25519.PublicKey)
		if !ok {
			return errors.New("kid names a key that is not Ed25519")
		}
		if !ed25519.Verify(key, []byte(signingInput), sig) {
			return errors.New("the signature does not verify")
		}
		return nil
	}
	return fmt.Errorf("algorithm %q is not supported", alg) // unreachable: VerifyIDToken allowlists first
}

// digestFor hashes the signing input for a given algorithm.
func digestFor(alg, signingInput string) (crypto.Hash, []byte) {
	switch alg {
	case "RS384", "ES384":
		sum := sha512.Sum384([]byte(signingInput))
		return crypto.SHA384, sum[:]
	case "RS512":
		sum := sha512.Sum512([]byte(signingInput))
		return crypto.SHA512, sum[:]
	default: // RS256, PS256, ES256
		sum := sha256.Sum256([]byte(signingInput))
		return crypto.SHA256, sum[:]
	}
}

// esCurve is the curve an ES* algorithm demands.
func esCurve(alg string) elliptic.Curve {
	if alg == "ES384" {
		return elliptic.P384()
	}
	return elliptic.P256()
}

// audienceOf reads aud as a string or list, ignoring non-string entries.
func audienceOf(claims map[string]any) []string {
	switch v := claims["aud"].(type) {
	case string:
		if v == "" {
			return nil
		}
		return []string{v}
	case []any:
		var out []string
		for _, e := range v {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// claimTime reads a numeric-date claim (JSON numbers decode as float64).
func claimTime(claims map[string]any, key string) (time.Time, bool) {
	f, ok := claims[key].(float64)
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}

// stringMembers keeps the string members of a JWK (kty, kid, n, e, crv, x, y, ...)
// and drops the rest (x5c, key_ops, ...), which verification does not use.
func stringMembers(m map[string]any) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}
