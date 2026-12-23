package oidc

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestNewFlow(t *testing.T) {
	f1, err := NewFlow("/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	f2, err := NewFlow("/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"state": f1.State, "nonce": f1.Nonce, "verifier": f1.Verifier} {
		if len(v) != 43 || strings.ContainsAny(v, "+=/") {
			t.Errorf("%s: got %q (%d chars), want 43 unpadded base64url chars (32 random bytes)", name, v, len(v))
		}
	}
	if f1.State == f2.State || f1.Nonce == f2.Nonce || f1.Verifier == f2.Verifier {
		t.Error("two flows must not reuse state, nonce or verifier")
	}
	if f1.Next != "/dashboard" {
		t.Errorf("Next: got %q", f1.Next)
	}
	if d := time.Since(f1.Created); d > 5*time.Second || d < -time.Second {
		t.Errorf("Created: got %v, want ~now", f1.Created)
	}

	dangerous, err := NewFlow("https://evil.example.com/x")
	if err != nil {
		t.Fatal(err)
	}
	if dangerous.Next != "/" {
		t.Errorf("Next must go through SafeNext, got %q", dangerous.Next)
	}
}

func TestSameState(t *testing.T) {
	if !SameState("abc123", "abc123") {
		t.Error("equal states must match")
	}
	for _, pair := range [][2]string{{"abc", "abd"}, {"abc", "ab"}, {"", ""}, {"", "abc"}, {"abc", ""}} {
		if SameState(pair[0], pair[1]) {
			t.Errorf("SameState(%q, %q) must be false", pair[0], pair[1])
		}
	}
}

func TestPKCEChallenge(t *testing.T) {
	// RFC 7636 appendix B: the canonical verifier/challenge pair.
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const want = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := PKCEChallenge(verifier); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestSafeNext(t *testing.T) {
	tests := []struct{ raw, want string }{
		{"/dashboard", "/dashboard"},
		{"/p?a=b&c=d#frag", "/p?a=b&c=d#frag"},
		{"/p?next=http://ok.example/x", "/p?next=http://ok.example/x"}, // colon after "?" is data, not a scheme
		{"", "/"},
		{"/", "/"},
		{"dashboard", "/"},                 // not absolute-path
		{"//evil.example.com", "/"},        // protocol-relative
		{`/\evil.example.com`, "/"},        // browsers read "\host" as "//host"
		{`/a\b`, "/"},                      // a stray backslash can become a separator
		{"http://evil.example.com/x", "/"}, // absolute URL
		{"javascript:alert(1)", "/"},       // scheme, not a path
		{"/a:b/c", "/"},                    // colon in the path could smuggle a scheme
		{"/ok?x=y:z", "/ok?x=y:z"},         // colon only after "?" is fine
		{"/bad\nheader", "/"},              // control characters must never reach a header
		{"/bad\x00char", "/"},              //
		{"/del\x7fchar", "/"},              //
		{" /leading-space", "/"},           //
	}
	for _, tc := range tests {
		if got := SafeNext(tc.raw); got != tc.want {
			t.Errorf("SafeNext(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestSealOpenFlow(t *testing.T) {
	flow, err := NewFlow("/home")
	if err != nil {
		t.Fatal(err)
	}
	key := []byte("cookie-signing-key-0123456789abcdef")

	sealed, err := SealFlow(flow, key)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(sealed, "+/=") {
		t.Errorf("a cookie value must be base64url-safe, got %q", sealed)
	}

	opened, err := OpenFlow(sealed, key, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if opened.State != flow.State || opened.Nonce != flow.Nonce || opened.Verifier != flow.Verifier || opened.Next != flow.Next {
		t.Errorf("roundtrip changed the flow: %+v -> %+v", flow, opened)
	}
	if !opened.Created.Equal(flow.Created) {
		t.Errorf("Created: got %v, want %v", opened.Created, flow.Created)
	}

	if _, err := OpenFlow(sealed, []byte("other-key-0123456789abcdef0123456789"), 10*time.Minute); !errors.Is(err, ErrFlow) {
		t.Errorf("wrong key: got %v, want ErrFlow", err)
	}
	tampered := sealed[:len(sealed)-2] + "xx"
	if _, err := OpenFlow(tampered, key, 10*time.Minute); !errors.Is(err, ErrFlow) {
		t.Errorf("bad MAC: got %v, want ErrFlow", err)
	}

	stale := flow
	stale.Created = time.Now().Add(-2 * time.Hour)
	if _, err := OpenFlow(mustSeal(t, stale, key), key, time.Hour); !errors.Is(err, ErrFlow) {
		t.Errorf("older than maxAge: got %v, want ErrFlow", err)
	}

	for _, junk := range []string{"", "x", "a.b", sealed[:strings.Index(sealed, ".")], mustSeal(t, Flow{Nonce: "n"}, key), mustSeal(t, Flow{State: "s"}, key)} {
		if _, err := OpenFlow(junk, key, 10*time.Minute); !errors.Is(err, ErrFlow) {
			t.Errorf("OpenFlow(%q): got %v, want ErrFlow", junk, err)
		}
	}
}

func mustSeal(t *testing.T, f Flow, key []byte) string {
	t.Helper()
	v, err := SealFlow(f, key)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestFlowCookie(t *testing.T) {
	c := FlowCookie("gokit_oidc", "v1", "/api/auth/oidc", true, 10*time.Minute)
	if c.Name != "gokit_oidc" || c.Value != "v1" || c.Path != "/api/auth/oidc" {
		t.Errorf("identity fields wrong: %+v", c)
	}
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
		t.Errorf("flags wrong: HttpOnly=%v Secure=%v SameSite=%v", c.HttpOnly, c.Secure, c.SameSite)
	}
	if c.MaxAge != 600 {
		t.Errorf("Max-Age: got %d, want 600", c.MaxAge)
	}

	insecure := FlowCookie("n", "v", "/", false, time.Minute)
	if insecure.Secure {
		t.Error("Secure must follow the parameter (plain-HTTP dev boxes)")
	}

	cc := ClearCookie("gokit_oidc", "/api/auth/oidc", true)
	if cc.Value != "" || cc.MaxAge != -1 {
		t.Errorf("clearing cookie: %+v", cc)
	}
	if !cc.Expires.Equal(time.Unix(0, 0).UTC()) {
		t.Errorf("Expires: got %v, want the epoch", cc.Expires)
	}
	if cc.Path != "/api/auth/oidc" || !cc.HttpOnly || cc.SameSite != http.SameSiteLaxMode {
		t.Errorf("cleared cookie must match the original's attributes: %+v", cc)
	}
}

func TestFlowKeyTooShort(t *testing.T) {
	f, err := NewFlow("/")
	if err != nil {
		t.Fatal(err)
	}
	long := []byte("cookie-signing-key-0123456789abcdef")
	sealed, err := SealFlow(f, long)
	if err != nil {
		t.Fatal(err)
	}
	for _, short := range [][]byte{nil, {}, []byte("short"), long[:MinFlowKeyLen-1]} {
		if _, err := SealFlow(f, short); !errors.Is(err, ErrFlow) {
			t.Errorf("SealFlow with a %d-byte key: got %v, want ErrFlow", len(short), err)
		}
		if _, err := OpenFlow(sealed, short, time.Hour); !errors.Is(err, ErrFlow) {
			t.Errorf("OpenFlow with a %d-byte key: got %v, want ErrFlow", len(short), err)
		}
	}
}

func TestFlowMACIsDomainSeparated(t *testing.T) {
	// A bare HMAC-SHA256 of the payload under the same key (what an app might sign elsewhere) must not open.
	f, err := NewFlow("/")
	if err != nil {
		t.Fatal(err)
	}
	key := []byte("cookie-signing-key-0123456789abcdef")
	sealed, err := SealFlow(f, key)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.SplitN(sealed, ".", 2)[0]
	m := hmac.New(sha256.New, key)
	m.Write([]byte(body))
	forged := body + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
	if _, err := OpenFlow(forged, key, time.Hour); !errors.Is(err, ErrFlow) {
		t.Fatalf("plain HMAC of the payload opened: %v", err)
	}
}
