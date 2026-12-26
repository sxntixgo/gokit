// Package audittest holds the conformance suite every audit.Store must pass —
// a Sink plus the three read/delete methods audit/sqlaudit provides. Run it
// in your app's tests, against your real database:
//
//	func TestAuditStore(t *testing.T) {
//	    audittest.Conformance(t, func() audittest.Store { return newTestStore(t) })
//	}
//
// The suite keeps fresh stores (newStore is called per subtest), second-
// precision timestamps and portable assertions so it runs unchanged against
// Postgres, SQLite and in-memory fakes.
package audittest

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sxntixgo/gokit/audit"
)

// Store is what an audit persistence backend must offer: the write side of
// audit.Sink plus the queries apps build screens on and the retention sweep.
// audit/sqlaudit.Store implements it; so does any in-memory fake.
type Store interface {
	audit.Sink
	// ListUser returns one user's events, newest first; types nil means all
	// event types; limit caps how many come back.
	ListUser(ctx context.Context, userID string, types []string, limit int) ([]audit.Event, error)
	// ListTarget answers "who changed task:123?": events recorded against
	// that exact target, newest first.
	ListTarget(ctx context.Context, target string, limit int) ([]audit.Event, error)
	// List answers an activity screen: events matching the filter, newest
	// first, with Limit and Offset for paging.
	List(ctx context.Context, f audit.Filter) ([]audit.Event, error)
	// DeleteBefore drops events older than t and reports how many went.
	DeleteBefore(ctx context.Context, t time.Time) (int, error)
}

// base is the fixed clock of the suite, truncated to seconds because SQLite-
// backed stores keep unix seconds and must round-trip what they were given.
var base = time.Date(2035, 1, 2, 3, 4, 5, 0, time.UTC)

func at(d time.Duration) time.Time { return base.Add(d) }

// ev builds a fully populated event: everything set except what f changes.
func ev(name string, f func(*audit.Event)) audit.Event {
	e := audit.Event{
		Time:      base,
		Type:      audit.SignInOK,
		UserID:    "user-1",
		Login:     name + "@example.com",
		Method:    "password",
		SessionID: "aaaaaaaaaaa1",
		IP:        "203.0.113.9",
		UserAgent: "TestAgent/1.0",
		Action:    "http.post",
		Target:    "task:" + name,
		Route:     "POST /api/tasks/{id}",
		Status:    201,
		Detail:    map[string]string{"mfa": "totp"},
	}
	if f != nil {
		f(&e)
	}
	return e
}

func put(t *testing.T, st Store, e audit.Event) {
	t.Helper()
	if err := st.Record(context.Background(), e); err != nil {
		t.Fatalf("Record(%s %v): %v", e.Type, e.Time.Format(time.RFC3339), err)
	}
}

func mustBe(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

// sameEvent compares everything a store must persist verbatim. Detail is
// compared key by key with nil and empty treated as one value (drivers differ
// on what NULL scans back as).
func sameEvent(label string, got, want audit.Event) []string { //nolint:revive // suite helper returns its complaints
	var problems []string
	check := func(name string, a, b any) {
		if a != b {
			problems = append(problems, fmt.Sprintf("%s: got %v, want %v", name, a, b))
		}
	}
	check("Type", got.Type, want.Type)
	check("UserID", got.UserID, want.UserID)
	check("Login", got.Login, want.Login)
	check("Method", got.Method, want.Method)
	check("SessionID", got.SessionID, want.SessionID)
	check("IP", got.IP, want.IP)
	check("UserAgent", got.UserAgent, want.UserAgent)
	check("Reason", got.Reason, want.Reason)
	check("Action", got.Action, want.Action)
	check("Target", got.Target, want.Target)
	check("Route", got.Route, want.Route)
	check("Status", got.Status, want.Status)
	if !got.Time.Equal(want.Time) {
		problems = append(problems, "Time: got "+got.Time.String()+", want "+want.Time.String())
	}
	if len(got.Detail) != len(want.Detail) {
		problems = append(problems, fmt.Sprintf("Detail: got %v, want %v", got.Detail, want.Detail))
	} else {
		for k, v := range want.Detail {
			if got.Detail[k] != v {
				problems = append(problems, "Detail["+k+"]: got "+got.Detail[k]+", want "+v)
			}
		}
	}
	for i := range problems {
		problems[i] = label + ": " + problems[i]
	}
	return problems
}

// Conformance runs the suite against implementations of Store. newStore must
// return a fresh empty store every call (each subtest gets its own).
func Conformance(t *testing.T, newStore func() Store) {
	ctx := context.Background()

	t.Run("RecordRoundTrip", func(t *testing.T) {
		st := newStore()
		want := ev("full", nil)
		put(t, st, want)

		got, err := st.ListUser(ctx, "user-1", nil, 10)
		mustBe(t, "ListUser after Record", err)
		if len(got) != 1 {
			t.Fatalf("ListUser returned %d events, want the one recorded: %+v", len(got), got)
		}
		for _, p := range sameEvent("round trip", got[0], want) {
			t.Error(p)
		}
	})

	t.Run("EmptyOptionalFields", func(t *testing.T) {
		st := newStore()
		minimal := audit.Event{Time: base, Type: audit.SessionStart} // everything else zero
		put(t, st, minimal)

		got, err := st.ListUser(ctx, "", nil, 10) // a session.start before the user is known has no UserID
		mustBe(t, "ListUser for empty user", err)
		if len(got) != 1 {
			t.Fatalf("empty-field event came back as %+v, want exactly one row", got)
		}
		for _, p := range sameEvent("minimal event", got[0], minimal) {
			t.Error(p)
		}
	})

	t.Run("ListUserNewestFirst", func(t *testing.T) {
		st := newStore()
		put(t, st, ev("old", func(e *audit.Event) { e.Time = at(-2 * time.Hour) }))
		put(t, st, ev("mid", func(e *audit.Event) { e.Time = at(-time.Hour) }))
		put(t, st, ev("new", func(e *audit.Event) { e.Time = base }))
		put(t, st, ev("other", func(e *audit.Event) { e.UserID = "user-2" }))

		got, err := st.ListUser(ctx, "user-1", nil, 0) // limit <= 0 means no cap
		mustBe(t, "ListUser", err)
		if len(got) != 3 {
			t.Fatalf("ListUser returned %d events, want the user's 3 (not user-2's): %+v", len(got), got)
		}
		wantLogins := []string{"new@example.com", "mid@example.com", "old@example.com"}
		for i, login := range wantLogins {
			if got[i].Login != login {
				t.Errorf("event %d has login %q, want %q (newest first)", i, got[i].Login, login)
			}
		}
	})

	t.Run("ListUserTypesFilter", func(t *testing.T) {
		st := newStore()
		put(t, st, ev("a", func(e *audit.Event) { e.Type = audit.SignInOK; e.Time = at(-time.Hour) }))
		put(t, st, ev("b", func(e *audit.Event) { e.Type = audit.SignInFailed; e.Reason = "bad_password" }))
		put(t, st, ev("c", func(e *audit.Event) { e.Type = audit.ActivityType; e.Time = at(time.Hour) }))

		got, err := st.ListUser(ctx, "user-1", []string{audit.SignInFailed}, 0)
		mustBe(t, "ListUser filtered by type", err)
		if len(got) != 1 || got[0].Type != audit.SignInFailed {
			t.Fatalf("type filter returned %+v, want only the signin.failed event", got)
		}
		if got[0].Reason != "bad_password" {
			t.Errorf("filtered event lost its reason: %+v", got[0])
		}

		got, err = st.ListUser(ctx, "user-1", []string{audit.SignInOK, audit.ActivityType}, 0)
		mustBe(t, "ListUser with two types", err)
		if len(got) != 2 {
			t.Errorf("two-type filter returned %d events, want 2: %+v", len(got), got)
		}

		got, err = st.ListUser(ctx, "user-1", []string{"nonexistent.type"}, 0)
		mustBe(t, "ListUser with an unknown type", err)
		if len(got) != 0 {
			t.Errorf("unknown type returned %+v, want none", got)
		}
	})

	t.Run("ListUserLimit", func(t *testing.T) {
		st := newStore()
		for i := range 5 {
			put(t, st, ev(strings.Repeat("x", i+1), func(e *audit.Event) { e.Time = base.Add(time.Duration(i) * time.Hour) }))
		}

		got, err := st.ListUser(ctx, "user-1", nil, 2)
		mustBe(t, "ListUser with limit", err)
		if len(got) != 2 {
			t.Fatalf("limit=2 returned %d events, want 2", len(got))
		}
		if got[0].Login != "xxxxx@example.com" || got[1].Login != "xxxx@example.com" {
			t.Errorf("limit returned the wrong slice (must be the newest): %+v, %+v", got[0].Login, got[1].Login)
		}
	})

	t.Run("ListTarget", func(t *testing.T) {
		st := newStore()
		put(t, st, ev("first", func(e *audit.Event) { e.Target = "task:123"; e.Time = at(-time.Hour); e.UserID = "ana" }))
		put(t, st, ev("second", func(e *audit.Event) { e.Target = "task:123"; e.UserID = "bea" }))
		put(t, st, ev("other", func(e *audit.Event) { e.Target = "task:999" }))

		got, err := st.ListTarget(ctx, "task:123", 10)
		mustBe(t, "ListTarget", err)
		if len(got) != 2 {
			t.Fatalf("ListTarget returned %d events, want the two touching task:123: %+v", len(got), got)
		}
		if got[0].UserID != "bea" || got[1].UserID != "ana" {
			t.Errorf("ListTarget not newest first: %q then %q", got[0].UserID, got[1].UserID)
		}

		got, err = st.ListTarget(ctx, "task:none", 10)
		mustBe(t, "ListTarget for an untouched target", err)
		if len(got) != 0 {
			t.Errorf("unknown target returned %+v, want none", got)
		}

		got, _ = st.ListTarget(ctx, "task:123", 1)
		if len(got) != 1 || got[0].UserID != "bea" {
			t.Errorf("ListTarget limit=1 returned %+v, want only the newest", got)
		}
	})

	t.Run("DeleteBefore", func(t *testing.T) {
		st := newStore()
		put(t, st, ev("ancient", func(e *audit.Event) { e.Time = at(-48 * time.Hour) }))
		put(t, st, ev("stale", func(e *audit.Event) { e.Time = at(-24 * time.Hour) }))
		put(t, st, ev("fresh", func(e *audit.Event) { e.Time = base }))

		n, err := st.DeleteBefore(ctx, base.Add(-24*time.Hour)) // strictly older than that moment
		mustBe(t, "DeleteBefore", err)
		if n != 1 {
			t.Errorf("DeleteBefore removed %d rows, want 1 (strictly before the cut)", n)
		}
		got, _ := st.ListUser(ctx, "user-1", nil, 0)
		if len(got) != 2 || got[0].Login != "fresh@example.com" {
			t.Errorf("after DeleteBefore the trail is %+v, want stale+fresh newest first", logins(got))
		}

		n, err = st.DeleteBefore(ctx, base.Add(time.Hour)) // sweep everything older than an hour ahead
		mustBe(t, "second DeleteBefore", err)
		if n != 2 {
			t.Errorf("second sweep removed %d rows, want the remaining 2", n)
		}
		n, err = st.DeleteBefore(ctx, base.Add(time.Hour)) // idempotent
		mustBe(t, "third DeleteBefore", err)
		if n != 0 {
			t.Errorf("DeleteBefore on an empty trail removed %d rows, want 0", n)
		}
	})

	t.Run("List", func(t *testing.T) {
		st := newStore()
		for _, e := range []audit.Event{
			ev("a1", func(e *audit.Event) { e.Time = at(1 * time.Second); e.UserID = "a" }),
			ev("b2", func(e *audit.Event) { e.Time = at(2 * time.Second); e.UserID = "b"; e.Type = audit.SignInFailed }),
			ev("a3", func(e *audit.Event) { e.Time = at(3 * time.Second); e.UserID = "a"; e.Type = audit.ActivityType }),
			ev("b4", func(e *audit.Event) { e.Time = at(4 * time.Second); e.UserID = "b"; e.Type = audit.ActivityType }),
			ev("a5", func(e *audit.Event) { e.Time = at(5 * time.Second); e.UserID = "a"; e.Type = audit.SignOut }),
		} {
			put(t, st, e)
		}
		for _, tc := range []struct {
			name string
			f    audit.Filter
			want string
		}{
			{"everything", audit.Filter{}, "a5@example.com b4@example.com a3@example.com b2@example.com a1@example.com "},
			{"user", audit.Filter{UserID: "a"}, "a5@example.com a3@example.com a1@example.com "},
			{"types", audit.Filter{Types: []string{audit.ActivityType, audit.SignInFailed}}, "b4@example.com a3@example.com b2@example.com "},
			{"since inclusive", audit.Filter{Since: at(4 * time.Second)}, "a5@example.com b4@example.com "},
			{"until exclusive", audit.Filter{Until: at(2 * time.Second)}, "a1@example.com "},
			{"window", audit.Filter{Since: at(2 * time.Second), Until: at(5 * time.Second)}, "b4@example.com a3@example.com b2@example.com "},
			{"limit", audit.Filter{Limit: 2}, "a5@example.com b4@example.com "},
			{"page 2", audit.Filter{Limit: 2, Offset: 2}, "a3@example.com b2@example.com "},
			{"offset only", audit.Filter{Offset: 3}, "b2@example.com a1@example.com "},
			{"all filters", audit.Filter{UserID: "b", Types: []string{audit.ActivityType}, Since: at(time.Second), Until: at(9 * time.Second), Limit: 5}, "b4@example.com "},
			{"nothing", audit.Filter{UserID: "nobody"}, ""},
		} {
			got, err := st.List(ctx, tc.f)
			mustBe(t, "List "+tc.name, err)
			if logins(got) != tc.want {
				t.Errorf("List %s = %q, want %q", tc.name, logins(got), tc.want)
			}
		}
	})

	t.Run("DetailRoundTrip", func(t *testing.T) {
		st := newStore()
		want := ev("detail", nil)
		want.Detail = map[string]string{"mfa": "totp", "roles": "admin,ops"}
		put(t, st, want)

		got, err := st.ListUser(ctx, "user-1", nil, 0)
		mustBe(t, "ListUser after Detail Record", err)
		if len(got) != 1 {
			t.Fatalf("came back as %+v, want one event", got)
		}
		if problems := sameEvent("detail round trip", got[0], want); len(problems) > 0 {
			for _, p := range problems {
				t.Error(p)
			}
		}

		nilDetail := ev("nodetail", func(e *audit.Event) { e.Detail = nil })
		put(t, st, nilDetail)
		got, err = st.ListUser(ctx, "user-1", nil, 0)
		mustBe(t, "ListUser after nil-Detail Record", err)
		for _, e := range got {
			if e.Login == "nodetail@example.com" && len(e.Detail) != 0 {
				t.Errorf("nil Detail came back as %v, want empty", e.Detail)
			}
		}
	})
}

func logins(events []audit.Event) string {
	out := ""
	for _, e := range events {
		out += e.Login + " "
	}
	return out
}
