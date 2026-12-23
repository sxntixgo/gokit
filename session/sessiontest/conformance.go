// Package sessiontest holds the conformance suite every session.Store must
// pass. Run it in your app's tests, against your real database:
//
//	func TestSessionStore(t *testing.T) {
//	    sessiontest.Conformance(t, func() session.Store { return newTestStore(t) })
//	}
//
// The suite keeps fresh stores (newStore is called per subtest), second-
// precision timestamps and portable assertions so it runs unchanged against
// Postgres, SQLite and in-memory fakes.
package sessiontest

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sxntixgo/gokit/session"
)

// base is the fixed clock of the suite: far future, so rows are "alive"
// unless a test says otherwise. Truncated to seconds because SQLite-backed
// stores keep unix seconds and must round-trip what they were given.
var base = time.Date(2035, 1, 2, 3, 4, 5, 0, time.UTC)

func alive() session.Session { // created an hour ago, seen now, due in a day
	return session.Session{
		ID:        id("alive"),
		UserID:    "user-1",
		Device:    "laptop",
		CreatedAt: base.Add(-time.Hour),
		LastSeen:  base,
		ExpiresAt: base.Add(24 * time.Hour),
	}
}

// id derives a distinct fake session id (a Store must treat ids as opaque).
func id(name string) string { return pad(name) }

func pad(s string) string { // fixed-ish width keeps failure output readable
	for len(s) < 12 {
		s += "_"
	}
	return s
}

// put stores a copy of the alive session changed by f.
func put(t *testing.T, st session.Store, name string, f func(*session.Session)) session.Session {
	t.Helper()
	s := alive()
	s.ID = id(name)
	if f != nil {
		f(&s)
	}
	if err := st.Create(context.Background(), s); err != nil {
		t.Fatalf("Create(%s): %v", s.ID, err)
	}
	return s
}

func get(t *testing.T, st session.Store, sid string) (session.Session, error) {
	t.Helper()
	return st.Get(context.Background(), sid)
}

// sameData treats nil and empty as one value: drivers differ on what a NULL
// column scans back as.
func sameData(a, b []byte) bool { return len(a) == len(b) && (len(a) == 0 || bytes.Equal(a, b)) }

// mustBe checks err matches want exactly when want != nil, else is nil.
func mustBe(t *testing.T, what string, err, want error) {
	t.Helper()
	if want == nil {
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return
	}
	if !errors.Is(err, want) {
		t.Fatalf("%s: got %v, want an error matching %v", what, err, want)
	}
}

func fields(t *testing.T, label string, got, want session.Session) {
	t.Helper()
	if got.UserID != want.UserID || got.Device != want.Device || !sameData(got.Data, want.Data) {
		t.Errorf("%s: got %+v, want user=%q device=%q data=%q", label, got, want.UserID, want.Device, want.Data)
	}
	for _, c := range []struct {
		name      string
		got, want time.Time
	}{
		{"CreatedAt", got.CreatedAt, want.CreatedAt},
		{"LastSeen", got.LastSeen, want.LastSeen},
		{"ExpiresAt", got.ExpiresAt, want.ExpiresAt},
	} {
		if !c.got.Equal(c.want) {
			t.Errorf("%s %s: got %v, want %v", label, c.name, c.got, c.want)
		}
	}
}

// Conformance runs the suite against implementations of session.Store.
// newStore must return a fresh empty store every call (each subtest gets its
// own; stores may be wiped between calls at your discretion).
func Conformance(t *testing.T, newStore func() session.Store) {
	ctx := context.Background()

	t.Run("GetUnknown", func(t *testing.T) {
		st := newStore()
		_, err := get(t, st, id("nobody"))
		mustBe(t, "Get of an unknown id", err, session.ErrNotFound)
	})

	t.Run("CreateGetRoundTrip", func(t *testing.T) {
		st := newStore()
		want := alive()
		want.Data = []byte(`{"flow":"oidc"}`)
		mustBe(t, "Create", st.Create(ctx, want), nil)
		got, err := get(t, st, want.ID)
		mustBe(t, "Get", err, nil)
		if got.ID != want.ID {
			t.Errorf("ID: got %q, want %q", got.ID, want.ID)
		}
		fields(t, "round trip", got, want)

		wantEmpty := alive()
		wantEmpty.ID = id("nodata")
		mustBe(t, "Create (nil data)", st.Create(ctx, wantEmpty), nil)
		got, err = get(t, st, wantEmpty.ID)
		mustBe(t, "Get (nil data)", err, nil)
		if len(got.Data) != 0 {
			t.Errorf("nil data came back as %q", got.Data)
		}
	})

	t.Run("Touch", func(t *testing.T) {
		st := newStore()
		s := put(t, st, "touched", nil)
		seen, exp := s.LastSeen.Add(time.Hour), s.ExpiresAt.Add(time.Hour)
		mustBe(t, "Touch", st.Touch(ctx, s.ID, seen, exp), nil)
		got, err := get(t, st, s.ID)
		mustBe(t, "Get after Touch", err, nil)
		if !got.LastSeen.Equal(seen) || !got.ExpiresAt.Equal(exp) {
			t.Errorf("Touch stored %v/%v, want %v/%v", got.LastSeen, got.ExpiresAt, seen, exp)
		}
		mustBe(t, "Touch of an unknown id", st.Touch(ctx, id("ghost"), seen, exp), session.ErrNotFound)
	})

	t.Run("SetData", func(t *testing.T) {
		st := newStore()
		s := put(t, st, "data", nil)
		mustBe(t, "SetData", st.SetData(ctx, s.ID, []byte("hello")), nil)
		got, err := get(t, st, s.ID)
		mustBe(t, "Get after SetData", err, nil)
		if !bytes.Equal(got.Data, []byte("hello")) {
			t.Errorf("data: got %q, want %q", got.Data, "hello")
		}
		mustBe(t, "SetData(nil)", st.SetData(ctx, s.ID, nil), nil)
		got, err = get(t, st, s.ID)
		mustBe(t, "Get after SetData(nil)", err, nil)
		if len(got.Data) != 0 {
			t.Errorf("cleared data came back as %q", got.Data)
		}
		mustBe(t, "SetData on an unknown id", st.SetData(ctx, id("ghost"), []byte("x")), session.ErrNotFound)
	})

	t.Run("FieldLimits", func(t *testing.T) {
		st := newStore()
		maxDevice := strings.Repeat("d", session.MaxDeviceLen)
		mustBe(t, "Create at MaxDeviceLen", st.Create(ctx, session.Session{
			ID: id("maxdevice"), UserID: "u", Device: maxDevice, CreatedAt: base, LastSeen: base, ExpiresAt: base,
		}), nil)
		err := st.Create(ctx, session.Session{ID: id("longdev"), UserID: "u", Device: maxDevice + "x", CreatedAt: base, LastSeen: base, ExpiresAt: base})
		if err == nil {
			t.Error("Create with a device longer than MaxDeviceLen must fail")
		}

		s := put(t, st, "sizedata", nil)
		mustBe(t, "SetData at MaxDataLen", st.SetData(ctx, s.ID, bytes.Repeat([]byte("x"), session.MaxDataLen)), nil)
		if err := st.SetData(ctx, s.ID, bytes.Repeat([]byte("x"), session.MaxDataLen+1)); err == nil {
			t.Error("SetData past MaxDataLen must fail")
		}
	})

	t.Run("Delete", func(t *testing.T) {
		st := newStore()
		s := put(t, st, "doomed", nil)
		mustBe(t, "Delete", st.Delete(ctx, s.ID), nil)
		_, err := get(t, st, s.ID)
		mustBe(t, "Get after Delete", err, session.ErrNotFound)
		mustBe(t, "Delete again (idempotent)", st.Delete(ctx, s.ID), nil)
	})

	t.Run("DeleteUser", func(t *testing.T) {
		st := newStore()
		put(t, st, "u1-a", nil)
		put(t, st, "u1-b", func(s *session.Session) { s.UserID = "user-1" })
		put(t, st, "u2-c", func(s *session.Session) { s.UserID = "user-2" })

		n, err := st.DeleteUser(ctx, "user-1")
		mustBe(t, "DeleteUser", err, nil)
		if n != 2 {
			t.Errorf("DeleteUser deleted %d rows, want 2", n)
		}
		for _, name := range []string{"u1-a", "u1-b"} {
			if _, err := get(t, st, id(name)); !errors.Is(err, session.ErrNotFound) {
				t.Errorf("%s survived DeleteUser: %v", name, err)
			}
		}
		if _, err := get(t, st, id("u2-c")); err != nil {
			t.Errorf("DeleteUser touched another user's row: %v", err)
		}
		if n, err := st.DeleteUser(ctx, "user-none"); err != nil || n != 0 {
			t.Errorf("DeleteUser of nobody = %d, %v; want 0, nil", n, err)
		}
	})

	t.Run("DeleteUserExcept", func(t *testing.T) {
		st := newStore()
		keep := put(t, st, "keeper", nil)
		put(t, st, "gone-a", nil)
		put(t, st, "gone-b", nil)
		put(t, st, "other", func(s *session.Session) { s.UserID = "user-2" })

		n, err := st.DeleteUserExcept(ctx, "user-1", keep.ID)
		mustBe(t, "DeleteUserExcept", err, nil)
		if n != 2 {
			t.Errorf("DeleteUserExcept deleted %d rows, want 2", n)
		}
		if _, err := get(t, st, keep.ID); err != nil {
			t.Errorf("the kept session vanished: %v", err)
		}
		if _, err := get(t, st, id("other")); err != nil {
			t.Errorf("DeleteUserExcept touched another user's row: %v", err)
		}
		for _, name := range []string{"gone-a", "gone-b"} {
			if _, err := get(t, st, id(name)); !errors.Is(err, session.ErrNotFound) {
				t.Errorf("%s survived DeleteUserExcept: %v", name, err)
			}
		}
	})

	t.Run("DeleteExpired", func(t *testing.T) {
		st := newStore()
		put(t, st, "dead-1", func(s *session.Session) { s.ExpiresAt = base.Add(-time.Minute) })
		put(t, st, "dying-now", func(s *session.Session) { s.ExpiresAt = base }) // <= now is expired
		put(t, st, "alive-later", func(s *session.Session) { s.ExpiresAt = base.Add(time.Second) })

		n, err := st.DeleteExpired(ctx, base)
		mustBe(t, "DeleteExpired", err, nil)
		if n != 2 {
			t.Errorf("DeleteExpired removed %d rows, want 2 (expires_at <= now)", n)
		}
		for _, name := range []string{"dead-1", "dying-now"} {
			if _, err := get(t, st, id(name)); !errors.Is(err, session.ErrNotFound) {
				t.Errorf("%s survived DeleteExpired: %v", name, err)
			}
		}
		if _, err := get(t, st, id("alive-later")); err != nil {
			t.Errorf("a live row was deleted by the sweep: %v", err)
		}
		if n, err := st.DeleteExpired(ctx, base); err != nil || n != 0 {
			t.Errorf("second sweep = %d, %v; want 0, nil", n, err)
		}
	})

	t.Run("ListUser", func(t *testing.T) {
		st := newStore()
		put(t, st, "mine-1", nil)
		put(t, st, "mine-2", nil)
		put(t, st, "theirs", func(s *session.Session) { s.UserID = "user-2" })

		got, err := st.ListUser(ctx, "user-1")
		mustBe(t, "ListUser", err, nil)
		if len(got) != 2 {
			t.Fatalf("ListUser returned %d sessions: %+v", len(got), got)
		}
		want := map[string]bool{id("mine-1"): true, id("mine-2"): true}
		for _, s := range got {
			if !want[s.ID] {
				t.Errorf("ListUser returned %q, which belongs to someone else or vanished", s.ID)
			}
			if s.UserID != "user-1" || s.Device != alive().Device || !s.CreatedAt.Equal(alive().CreatedAt) {
				t.Errorf("ListUser row %+v does not match the stored session", s)
			}
		}

		empty, err := st.ListUser(ctx, "user-none")
		mustBe(t, "ListUser of nobody", err, nil)
		if len(empty) != 0 {
			t.Errorf("ListUser of an unknown user returned %+v, want none", empty)
		}
	})
}
