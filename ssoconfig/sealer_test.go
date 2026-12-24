package ssoconfig

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

var testSecretKey = []byte("0123456789abcdef0123456789abcdef") // exactly 32 bytes

func TestSealerRoundTrip(t *testing.T) {
	s, err := NewSealer(testSecretKey)
	if err != nil {
		t.Fatal(err)
	}
	const secret = "sup3r-s3cret-value"
	sealed, err := s.Seal(secret)
	if err != nil {
		t.Fatal(err)
	}
	if sealed == secret || strings.Contains(sealed, secret) {
		t.Errorf("Seal returned the plaintext: %q", sealed)
	}
	if !strings.HasPrefix(sealed, "v1:") {
		t.Errorf("sealed value %q must carry the v1: prefix", sealed)
	}
	got, err := s.Open(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if got != secret {
		t.Errorf("Open = %q, want %q", got, secret)
	}

	// Random nonce: sealing twice gives different ciphertext for one input.
	again, _ := s.Seal(secret)
	if again == sealed {
		t.Error("Seal reused its nonce; two sealings of the same value must differ")
	}

	// The empty secret seals and opens too (the Store decides NULL vs "").
	if e, err := NewSealer(testSecretKey); err != nil || func() bool { v, _ := e.Seal(""); o, _ := e.Open(v); return o != "" }() {
		t.Error("empty string must round trip")
	}
}

func TestSealerRejectsShortKeys(t *testing.T) {
	if _, err := NewSealer(make([]byte, 31)); !errors.Is(err, ErrSealed) && err == nil {
		t.Error("NewSealer accepted a 31-byte key")
	} else if err != nil && errors.Is(err, ErrSealed) {
		t.Errorf("a short app secret is a configuration error, not %v", ErrSealed)
	}
	if _, err := NewSealer(nil); err == nil {
		t.Error("NewSealer accepted an empty key")
	}
}

func TestSealerOpenRejectsGarbage(t *testing.T) {
	s, err := NewSealer(testSecretKey)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := s.Seal("value")
	body := strings.TrimPrefix(sealed, "v1:")

	bad := []string{
		"",
		"value",           // plaintext (no prefix)
		"v2:" + body,      // unknown version
		"v1:not-base64!!", // undecodable
		"v1:" + base64.RawURLEncoding.EncodeToString([]byte("short")), // truncated frame
	}
	for _, v := range bad {
		if _, err := s.Open(v); !errors.Is(err, ErrSealed) {
			t.Errorf("Open(%q): got %v, want ErrSealed", v, err)
		}
	}

	// Tampering: flip one bit of the ciphertext.
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0x01
	if _, err := s.Open("v1:" + base64.RawURLEncoding.EncodeToString(raw)); !errors.Is(err, ErrSealed) {
		t.Error("tampered ciphertext must not open")
	}

	// A different app secret cannot read it (the rotate-the-app-secret case).
	other, _ := NewSealer([]byte("ffffffffffffffffffffffffffffffff"))
	if _, err := other.Open(sealed); !errors.Is(err, ErrSealed) {
		t.Error("wrong key must not open the value")
	}
}
