package accounts

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

// PBKDF2-HMAC-SHA256 at OWASP's cost: the strongest password hash the standard
// library has. The cost is stored with each hash, so raising it later keeps the
// old ones working.
const (
	hashName = "pbkdf2-sha256"
	hashSize = 32
	saltSize = 16
	maxCost  = 10_000_000
)

var hashCost = 600_000 // a variable only so that this package's tests are quick

// HashPassword returns "pbkdf2-sha256$cost$salt$key".
func HashPassword(password string) (string, error) {
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("accounts: reading randomness for a salt: %w", err)
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, hashCost, hashSize)
	if err != nil {
		return "", fmt.Errorf("accounts: hashing: %w", err)
	}
	b64 := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("%s$%d$%s$%s", hashName, hashCost, b64(salt), b64(key)), nil
}

// CheckPassword reports whether password made hash. Anything that isn't one of
// HashPassword's results, the empty string included, never matches.
func CheckPassword(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != hashName {
		return false
	}
	cost, err := strconv.Atoi(parts[1])
	if err != nil || cost < 1 || cost > maxCost {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(want) != hashSize {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, cost, hashSize)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}
