package rolemap

import (
	"errors"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestResolve(t *testing.T) {
	news := Defaults("news")
	cases := []struct {
		name   string
		claims map[string]any
		want   string
		err    error
	}{
		{"admin", map[string]any{"groups": []any{"news-admins"}}, "admin", nil},
		{"user", map[string]any{"groups": []any{"news-users"}}, "user", nil},
		{"both: strongest rule wins whatever the claim order", map[string]any{"groups": []any{"news-users", "news-admins"}}, "admin", nil},
		{"other app's group only", map[string]any{"groups": []any{"todo-admins"}}, "", ErrNoGroup},
		{"[]string", map[string]any{"groups": []string{"x", "news-users"}}, "user", nil},
		{"single string", map[string]any{"groups": "news-admins"}, "admin", nil},
		{"missing claim", map[string]any{}, "", ErrNoGroup},
		{"wrong type", map[string]any{"groups": 42}, "", ErrNoGroup},
		{"non-string items skipped", map[string]any{"groups": []any{7, nil, " news-users "}}, "user", nil},
		{"case-sensitive", map[string]any{"groups": []any{"News-Admins"}}, "", ErrNoGroup},
		{"empty names", map[string]any{"groups": []any{"", "  "}}, "", ErrNoGroup},
	}
	for _, c := range cases {
		got, err := news.Resolve(c.claims)
		if got != c.want || !errors.Is(err, c.err) && !(err == nil && c.err == nil) {
			t.Errorf("%s: Resolve = %q, %v; want %q, %v", c.name, got, err, c.want, c.err)
		}
	}
}

func TestFromEnv(t *testing.T) {
	m, err := FromEnv("learn", env(map[string]string{
		"LEARN_SSO_GROUPS": " learn-admins=admin, learn-teachers=teacher,learn-users=student ",
	}))
	if err != nil {
		t.Fatal(err)
	}
	for groups, want := range map[string]string{"learn-teachers": "teacher", "learn-users": "student", "learn-admins": "admin"} {
		if got, _ := m.Resolve(map[string]any{"groups": []any{groups, "learn-users"}}); got != want {
			t.Errorf("%s → %q, want %q", groups, got, want)
		}
	}

	m, err = FromEnv("llm-bench", env(map[string]string{"LLM_BENCH_SSO_GROUPS_CLAIM": "roles"}))
	if err != nil || m.Claim != "roles" || m.Rules[0] != (Rule{"llm-bench-admins", "admin"}) {
		t.Errorf("claim override / app name with a dash: %+v, %v", m, err)
	}
	if got, _ := m.Resolve(map[string]any{"roles": []any{"llm-bench-users"}}); got != "user" {
		t.Errorf("custom claim: got %q", got)
	}

	m, err = FromEnv("jobs", env(nil))
	if err != nil || len(m.Rules) != 2 || m.Claim != DefaultClaim {
		t.Errorf("no env → defaults: %+v, %v", m, err)
	}

	for _, bad := range []string{"a", "=x", "a=", "a=b,a=c", "a=b,,c=d"} {
		if _, err := FromEnv("jobs", env(map[string]string{"JOBS_SSO_GROUPS": bad})); err == nil {
			t.Errorf("JOBS_SSO_GROUPS=%q accepted, want an error", bad)
		}
	}
}

func TestErrNoGroupIsShowable(t *testing.T) {
	if ErrNoGroup.Error() == "" {
		t.Fatal("empty message")
	}
}
