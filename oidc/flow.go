package oidc

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// NewFlow starts a login attempt for the local path next (sanitized with
// SafeNext): 32 random bytes each, base64url without padding, for State,
// Nonce and Verifier; Created is now. Keep the result server-side — only its
// sealed form belongs in a cookie.
func NewFlow(next string) (Flow, error) {
	f := Flow{Next: SafeNext(next), Created: time.Now()}
	var err error
	if f.State, err = randomToken(); err != nil {
		return Flow{}, err
	}
	if f.Nonce, err = randomToken(); err != nil {
		return Flow{}, err
	}
	if f.Verifier, err = randomToken(); err != nil {
		return Flow{}, err
	}
	return f, nil
}

// randomToken returns 32 crypto-random bytes as 43 base64url characters.
func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("oidc: reading randomness: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// SameState compares two secrets in constant time. An empty side never
// matches, so a missing cookie or query parameter fails closed. Use it for
// both the state and the nonce comparison; wrap ErrState when it returns
// false in your callback handler.
func SameState(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// PKCEChallenge is base64url(SHA-256(verifier)) without padding: the S256
// code_challenge that goes into the authorize URL for a given Flow.Verifier.
func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// SafeNext reduces a user-supplied "where to go after login" value to a path
// on this app: it must start with "/", never be protocol-relative (//host or
// /\host), contain backslashes, control characters or a scheme. Anything else
// becomes "/", so the redirect can only ever stay local.
func SafeNext(raw string) string {
	if !strings.HasPrefix(raw, "/") {
		return "/"
	}
	if len(raw) == 1 { // just "/"
		return raw
	}
	if raw[1] == '/' || raw[1] == '\\' { // //host and /\host both read as another origin
		return "/"
	}
	if strings.ContainsRune(raw, '\\') { // browsers can turn any backslash into a separator
		return "/"
	}
	for i := 0; i < len(raw); i++ { // control characters must never reach a header or Location
		if c := raw[i]; c < 0x20 || c == 0x7f {
			return "/"
		}
	}
	path := raw
	if i := strings.IndexAny(raw, "?#"); i >= 0 { // a colon in the path could smuggle a scheme; after ? or # it is data
		path = raw[:i]
	}
	if strings.Contains(path, ":") {
		return "/"
	}
	return raw
}

// SealFlow serializes f and authenticates it with HMAC-SHA256 under key, as
// base64url(payload).base64url(mac) — compact enough for a cookie value. The
// payload stays readable, which is fine: the browser sees these values during
// the redirect anyway; the seal stops the client from tampering with them.
func SealFlow(f Flow, key []byte) (string, error) {
	if len(key) < MinFlowKeyLen {
		return "", fmt.Errorf("%w: key must be at least %d bytes", ErrFlow, MinFlowKeyLen)
	}
	data, err := json.Marshal(f)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrFlow, err)
	}
	body := base64.RawURLEncoding.EncodeToString(data)
	return body + "." + base64.RawURLEncoding.EncodeToString(signFlow(key, body)), nil
}

// OpenFlow verifies a SealFlow value under key and returns the flow. A bad
// MAC, malformed payload, missing state or verifier, or a Created older than
// maxAge (maxAge <= 0 disables that check) all yield an error wrapping
// ErrFlow — the app then restarts the login instead of trusting a stale or
// forged cookie.
func OpenFlow(v string, key []byte, maxAge time.Duration) (Flow, error) {
	if len(key) < MinFlowKeyLen {
		return Flow{}, fmt.Errorf("%w: key must be at least %d bytes", ErrFlow, MinFlowKeyLen)
	}
	parts := strings.Split(v, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return Flow{}, fmt.Errorf("%w: cookie value is not a sealed flow", ErrFlow)
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Flow{}, fmt.Errorf("%w: payload is not base64url: %v", ErrFlow, err)
	}
	mac, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Flow{}, fmt.Errorf("%w: mac is not base64url: %v", ErrFlow, err)
	}
	if !hmac.Equal(mac, signFlow(key, parts[0])) { // constant-time under the hood
		return Flow{}, fmt.Errorf("%w: authentication tag does not match", ErrFlow)
	}
	var f Flow
	if err := json.Unmarshal(data, &f); err != nil {
		return Flow{}, fmt.Errorf("%w: payload is not a flow: invalid JSON", ErrFlow)
	}
	if f.State == "" || f.Verifier == "" {
		return Flow{}, fmt.Errorf("%w: sealed flow carries no state or verifier", ErrFlow)
	}
	if maxAge > 0 && time.Since(f.Created) > maxAge {
		return Flow{}, fmt.Errorf("%w: flow is older than %v", ErrFlow, maxAge)
	}
	return f, nil
}

// signFlow is the HMAC-SHA256 over the encoded payload that SealFlow/OpenFlow
// authenticate with.
// MinFlowKeyLen is the shortest key SealFlow and OpenFlow accept: an empty or short key would let
// anyone forge a flow cookie.
const MinFlowKeyLen = 32

// flowMACContext separates this HMAC from anything else an app signs with the same secret.
const flowMACContext = "gokit/oidc flow v1\x00"

func signFlow(key []byte, body string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(flowMACContext))
	mac.Write([]byte(body))
	return mac.Sum(nil)
}

// FlowCookie wraps a sealed flow (or anything else login-sized) in the cookie
// attributes a CSRF-sensitive session value needs: HttpOnly, SameSite=Lax and
// Secure when the app runs on HTTPS. path should be the callback's directory
// so the value is sent to no other endpoint; maxAge <= 0 makes it a session
// cookie. The app decides name and storage; this only gets the flags right.
func FlowCookie(name, value, path string, secure bool, maxAge time.Duration) *http.Cookie {
	c := &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
	if maxAge > 0 {
		c.MaxAge = int(maxAge.Seconds())
	}
	return c
}

// ClearCookie returns the cookie that deletes name for path: it must carry the
// same Path/Secure/SameSite attributes as the original or browsers keep it.
func ClearCookie(name, path string, secure bool) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Path:     path,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
}
