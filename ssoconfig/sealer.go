package ssoconfig

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

// ErrSealed marks every failure of a Sealer: a value with another prefix, a
// truncated or tampered frame, or — the case that matters operationally — a
// value sealed under a different app secret. Apps surface it as "re-enter the
// client secret": after rotating the app secret the stored SSO secret cannot
// be read back ever, and only an admin typing it again restores SSO.
var ErrSealed = errors.New("ssoconfig: stored secret unreadable (wrong app secret or corrupted); re-enter the client secret")

// sealPrefix tags every sealed value so a plaintext that predates sealing (or
// a value from a future format) can never be mistaken for one.
const sealPrefix = "v1:"

// keyInfo binds the derived key to this use: the same app secret used for,
// say, session cookie keys yields a different SSO key.
var keyInfo = []byte("gokit/ssoconfig v1")

// minAppSecretLen is the shortest app secret a Sealer accepts — 32 bytes of
// entropy so the derived AES-256 key is a full-strength one.
const minAppSecretLen = 32

// Sealer encrypts the OIDC client secret for storage with AES-256-GCM. The
// key is derived from the app's own secret (the one that already seals other
// sensitive material), so apps manage exactly one secret; a Store never sees
// plaintext, and a database dump yields nothing usable. A Sealer is safe for
// concurrent use.
type Sealer struct {
	aead cipher.AEAD
}

// NewSealer derives the SSO key as HMAC-SHA256(appSecret, "gokit/ssoconfig v1")
// and returns a Sealer using it. appSecret must be at least 32 bytes; that is
// a configuration mistake, so it is reported plainly, not as ErrSealed.
func NewSealer(appSecret []byte) (*Sealer, error) {
	if len(appSecret) < minAppSecretLen {
		return nil, fmt.Errorf("ssoconfig: app secret must be at least %d bytes, got %d", minAppSecretLen, len(appSecret))
	}
	mac := hmac.New(sha256.New, appSecret)
	mac.Write(keyInfo)
	key := mac.Sum(nil) // 32 bytes → AES-256

	block, err := aes.NewCipher(key)
	if err != nil { // cannot happen with a 32-byte key
		return nil, fmt.Errorf("ssoconfig: deriving the sealing key: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("ssoconfig: deriving the sealing key: %w", err)
	}
	return &Sealer{aead: aead}, nil
}

// Seal encrypts plaintext as "v1:" + base64url(nonce || ciphertext) with a
// fresh random nonce per call, so equal secrets never look equal at rest.
func (s *Sealer) Seal(plaintext string) (string, error) {
	nonce := make([]byte, s.aead.NonceSize()) // 12 bytes
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("ssoconfig: sealing: %w", err)
	}
	frame := s.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return sealPrefix + base64.RawURLEncoding.EncodeToString(frame), nil
}

// Open decrypts a Seal output. Anything that is not an intact v1 frame sealed
// under this Sealer's key — foreign prefix, undecodable or truncated base64,
// flipped bit, different app secret — returns an error wrapping ErrSealed;
// the message never quotes the value.
func (s *Sealer) Open(sealed string) (string, error) {
	if len(sealed) <= len(sealPrefix) || sealed[:len(sealPrefix)] != sealPrefix {
		return "", fmt.Errorf("%w: missing %q prefix", ErrSealed, sealPrefix)
	}
	frame, err := base64.RawURLEncoding.DecodeString(sealed[len(sealPrefix):])
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrSealed, err)
	}
	if len(frame) < s.aead.NonceSize()+s.aead.Overhead() { // no room for nonce + tag
		return "", fmt.Errorf("%w: truncated frame", ErrSealed)
	}
	plain, err := s.aead.Open(nil, frame[:s.aead.NonceSize()], frame[s.aead.NonceSize():], nil)
	if err != nil { // authentication failed: tampered or wrong key
		return "", fmt.Errorf("%w: %v", ErrSealed, err)
	}
	return string(plain), nil
}
