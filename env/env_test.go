package env

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

// lookup turns a map into the func(string) string every helper takes, so tests
// never touch the process environment.
func lookup(vals map[string]string) func(string) string {
	return func(key string) string { return vals[key] }
}

func TestString(t *testing.T) {
	getenv := lookup(map[string]string{"SET": "value", "EMPTY": ""})
	if got := String(getenv, "SET", "def"); got != "value" {
		t.Errorf("set key: got %q, want %q", got, "value")
	}
	if got := String(getenv, "EMPTY", "def"); got != "def" {
		t.Errorf("empty value must fall back to the default, got %q", got)
	}
	if got := String(getenv, "MISSING", "def"); got != "def" {
		t.Errorf("missing key: got %q, want %q", got, "def")
	}
}

func TestInt(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		def  int
		want int
		err  bool
	}{
		{"set", "8080", 5000, 8080, false},
		{"negative", "-3", 0, -3, false},
		{"missing uses default", "", 5000, 5000, false},
		{"garbage errors", "80x0", 5000, 5000, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			getenv := lookup(map[string]string{"K": tc.raw})
			got, err := Int(getenv, "K", tc.def)
			if got != tc.want {
				t.Errorf("got %d, want %d", got, tc.want)
			}
			if tc.err && err == nil {
				t.Fatal("want an error for a non-integer value")
			}
			if !tc.err && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.err {
				if !errors.Is(err, strconv.ErrSyntax) {
					t.Errorf("error must wrap the parse failure for errors.Is, got %v", err)
				}
				if !strings.Contains(err.Error(), "K") {
					t.Errorf("error must name the key, got %v", err)
				}
			}
		})
	}
}

func TestBool(t *testing.T) {
	trueVals := []string{"1", "true", "yes", "on", "TRUE", "Yes", "ON"}
	falseVals := []string{"0", "false", "no", "off", "False", "NO", "Off"}
	for _, raw := range trueVals {
		got, err := Bool(lookup(map[string]string{"K": raw}), "K", false)
		if err != nil || !got {
			t.Errorf("%q: got (%v, %v), want (true, nil)", raw, got, err)
		}
	}
	for _, raw := range falseVals {
		got, err := Bool(lookup(map[string]string{"K": raw}), "K", true)
		if err != nil || got {
			t.Errorf("%q: got (%v, %v), want (false, nil)", raw, got, err)
		}
	}
	if got, err := Bool(lookup(nil), "K", true); !got || err != nil {
		t.Errorf("missing key must return the default: got (%v, %v)", got, err)
	}
	if _, err := Bool(lookup(map[string]string{"K": "maybe"}), "K", false); err == nil {
		t.Fatal("want an error for a value that is not a boolean")
	} else if !strings.Contains(err.Error(), "maybe") {
		t.Errorf("error should quote the bad value, got %v", err)
	}
}

func TestDuration(t *testing.T) {
	d, err := Duration(lookup(map[string]string{"K": "90s"}), "K", time.Minute)
	if err != nil || d != 90*time.Second {
		t.Fatalf("got (%v, %v), want (90s, nil)", d, err)
	}
	d, err = Duration(lookup(nil), "K", time.Hour)
	if err != nil || d != time.Hour {
		t.Fatalf("missing key: got (%v, %v), want the default", d, err)
	}
	if _, err := Duration(lookup(map[string]string{"K": "soon"}), "K", time.Minute); err == nil {
		t.Fatal("want an error for a non-duration value")
	}
}

func TestList(t *testing.T) {
	if got := List(lookup(nil), "K"); len(got) != 0 {
		t.Errorf("missing key: got %v, want empty", got)
	}
	got := List(lookup(map[string]string{"K": "a,, b ,c, ,d "}), "K")
	want := []string{"a", "b", "c", "d"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	if got := List(lookup(map[string]string{"K": " , "}), "K"); len(got) != 0 {
		t.Errorf("only separators: got %v, want empty", got)
	}
	if got := List(lookup(map[string]string{"K": "one"}), "K"); len(got) != 1 || got[0] != "one" {
		t.Errorf("single item: got %v, want [one]", got)
	}
}

func TestRequire(t *testing.T) {
	getenv := lookup(map[string]string{"A": "x", "B": "", "C": "y", "D": ""})
	if err := Require(getenv, "A"); err != nil {
		t.Errorf("present key: unexpected error %v", err)
	}
	err := Require(getenv, "A", "B", "C", "D")
	if err == nil {
		t.Fatal("want one error naming every missing key")
	}
	msg := err.Error()
	for _, key := range []string{"B", "D"} {
		if !strings.Contains(msg, key) {
			t.Errorf("error %q must name the missing key %s", msg, key)
		}
	}
	if strings.Count(msg, ",") < 1 {
		t.Errorf("missing keys must be listed together in one error: %q", msg)
	}
}
