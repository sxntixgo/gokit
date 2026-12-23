// Package env reads settings from the environment. Every helper takes the
// getenv function instead of calling os.Getenv itself, so tests pass a map
// lookup and apps stay free to layer their own sources underneath.
//
// An unset (or empty) variable always yields the default with no error; only a
// value that is present but unparseable produces one, naming the key and
// wrapping the parse failure for errors.Is.
package env

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// String returns the value of key, or def when the variable is unset or empty.
func String(getenv func(string) string, key, def string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return def
}

// Int parses key as an integer. Unset yields def; a bad value yields def with
// an error wrapping strconv.ErrSyntax.
func Int(getenv func(string) string, key string, def int) (int, error) {
	raw := getenv(key)
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def, fmt.Errorf("env %s=%q: %w", key, raw, err)
	}
	return n, nil
}

// Bool parses key as a boolean: 1/true/yes/on and 0/false/no/off, in any case.
// Unset yields def; anything else yields def with an error.
func Bool(getenv func(string) string, key string, def bool) (bool, error) {
	switch strings.ToLower(getenv(key)) {
	case "":
		return def, nil
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return def, fmt.Errorf("env %s=%q: not a boolean (use 1/0, true/false, yes/no or on/off)", key, getenv(key))
	}
}

// Duration parses key with time.ParseDuration. Unset yields def; a bad value
// yields def with an error wrapping strconv.ErrSyntax.
func Duration(getenv func(string) string, key string, def time.Duration) (time.Duration, error) {
	raw := getenv(key)
	if raw == "" {
		return def, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return def, fmt.Errorf("env %s=%q: %w", key, raw, err)
	}
	return d, nil
}

// List splits key on commas, trims each item and drops the empty ones. An
// unset variable yields an empty slice.
func List(getenv func(string) string, key string) []string {
	raw := getenv(key)
	if raw == "" {
		return nil
	}
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// Require fails when any of keys is unset or empty, naming every missing one
// in the single returned error.
func Require(getenv func(string) string, keys ...string) error {
	var missing []string
	for _, key := range keys {
		if getenv(key) == "" {
			missing = append(missing, key)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("missing required environment variables: %s", strings.Join(missing, ", "))
}
