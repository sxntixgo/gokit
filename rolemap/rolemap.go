// Package rolemap turns the groups claim an identity provider sends (Authentik's
// "groups") into an app role, so every app answers "may this person sign in, and
// as what?" the same way:
//
//	m, err := rolemap.FromEnv("news", os.Getenv) // news-admins → admin, news-users → user
//	role, err := m.Resolve(userinfo)              // at the SSO callback, every sign-in
//	if errors.Is(err, rolemap.ErrNoGroup) { /* refuse: not in a group that may use the app */ }
//
// Membership is the invitation: the app creates the account on the first SSO
// sign-in and sets the role on every one, so removing someone from the group in
// the identity provider takes effect at their next sign-in. Local password
// accounts are the app's business and never pass through here.
package rolemap

import (
	"errors"
	"fmt"
	"strings"
)

// ErrNoGroup means none of the person's groups maps to a role: refuse the
// sign-in. Its text is safe to show to them.
var ErrNoGroup = errors.New("your account is not in a group that may use this app")

// DefaultClaim is the claim Authentik (and most providers) put groups in.
const DefaultClaim = "groups"

// Rule maps one group to one role.
type Rule struct{ Group, Role string }

// Map holds the rules in priority order: the first rule whose group the person
// is in wins, whatever the order of the groups in the claim. List the strongest
// role first.
type Map struct {
	Claim string // "" means DefaultClaim
	Rules []Rule
}

// Defaults is the homestack convention: <app>-admins → admin, <app>-users → user.
func Defaults(app string) Map {
	return Map{Claim: DefaultClaim, Rules: []Rule{{app + "-admins", "admin"}, {app + "-users", "user"}}}
}

// FromEnv starts from Defaults(app) and applies two optional overrides:
// <APP>_SSO_GROUPS ("learn-admins=admin,learn-teachers=teacher,learn-users=student",
// in priority order) and <APP>_SSO_GROUPS_CLAIM. APP is app upper-cased with
// "-" turned into "_". A malformed list is an error naming the bad pair, so a
// typo fails at startup instead of locking everyone out at sign-in.
func FromEnv(app string, getenv func(string) string) (Map, error) {
	m := Defaults(app)
	prefix := strings.ToUpper(strings.ReplaceAll(app, "-", "_"))
	if c := strings.TrimSpace(getenv(prefix + "_SSO_GROUPS_CLAIM")); c != "" {
		m.Claim = c
	}
	raw := strings.TrimSpace(getenv(prefix + "_SSO_GROUPS"))
	if raw == "" {
		return m, nil
	}
	var rules []Rule
	seen := map[string]bool{}
	for _, pair := range strings.Split(raw, ",") {
		group, role, ok := strings.Cut(strings.TrimSpace(pair), "=")
		group, role = strings.TrimSpace(group), strings.TrimSpace(role)
		if !ok || group == "" || role == "" {
			return Map{}, fmt.Errorf("rolemap: %s_SSO_GROUPS: %q is not group=role", prefix, strings.TrimSpace(pair))
		}
		if seen[group] {
			return Map{}, fmt.Errorf("rolemap: %s_SSO_GROUPS: group %q listed twice", prefix, group)
		}
		seen[group] = true
		rules = append(rules, Rule{group, role})
	}
	m.Rules = rules
	return m, nil
}

// Groups returns the group names in the claim: a list of strings (as JSON
// decodes it, []any) or a single string. Anything else counts as no groups.
// Names are trimmed; empty ones are dropped.
func (m Map) Groups(claims map[string]any) []string {
	claim := m.Claim
	if claim == "" {
		claim = DefaultClaim
	}
	var out []string
	add := func(s string) {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	switch v := claims[claim].(type) {
	case string:
		add(v)
	case []string:
		for _, s := range v {
			add(s)
		}
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok {
				add(s)
			}
		}
	}
	return out
}

// Resolve returns the role of the first rule whose group is in the claim, or
// ErrNoGroup. Group names compare exactly (case-sensitive, as Authentik does).
func (m Map) Resolve(claims map[string]any) (string, error) {
	in := map[string]bool{}
	for _, g := range m.Groups(claims) {
		in[g] = true
	}
	for _, r := range m.Rules {
		if in[r.Group] {
			return r.Role, nil
		}
	}
	return "", ErrNoGroup
}
