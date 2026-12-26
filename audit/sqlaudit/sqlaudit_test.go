package sqlaudit_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sxntixgo/gokit/audit"
	"github.com/sxntixgo/gokit/audit/audittest"
	"github.com/sxntixgo/gokit/audit/sqlaudit"
	"github.com/sxntixgo/gokit/session/sqlstore"
)

// sqlaudit.Store must satisfy the conformance contract apps test against.
var _ audittest.Store = (*sqlaudit.Store)(nil)

// -- a recording database/sql driver -----------------------------------------
//
// Enough of the driver protocol to capture the SQL text and arguments each
// Store method sends, and to hand back canned rows or affected counts (same
// approach as session/sqlstore's tests). It is not a SQL engine — the full
// audittest.Conformance suite runs against an in-memory store instead; these
// tests pin exactly what sqlaudit promises: statements per dialect, JSON
// detail encoding and newest-first ordering.

type call struct {
	query string
	args  []driver.Value
}

type fake struct {
	mu       sync.Mutex
	calls    []call
	rows     *fakeRows // handed to the next Query (consumed once)
	affected int64     // RowsAffected for every Exec
	execErr  error
}

func (f *fake) record(q string, args []driver.Value) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call{q, args})
}

// lastCall returns and forgets the most recent recorded statement.
func (f *fake) lastCall(t *testing.T) call {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		t.Fatal("no SQL was executed")
	}
	c := f.calls[len(f.calls)-1]
	f.calls = f.calls[:len(f.calls)-1]
	return c
}

type fakeRows struct {
	cols []string
	vals [][]driver.Value
	i    int
}

func (r *fakeRows) Columns() []string { return r.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.i >= len(r.vals) {
		return io.EOF
	}
	copy(dest, r.vals[r.i])
	r.i++
	return nil
}

type fakeStmt struct {
	f *fake
	q string
}

func (s *fakeStmt) Close() error  { return nil }
func (s *fakeStmt) NumInput() int { return -1 }

func (s *fakeStmt) Exec(args []driver.Value) (driver.Result, error) {
	s.f.record(s.q, args)
	if s.f.execErr != nil {
		return nil, s.f.execErr
	}
	return driver.RowsAffected(s.f.affected), nil
}

func (s *fakeStmt) Query(args []driver.Value) (driver.Rows, error) {
	s.f.record(s.q, args)
	if s.f.execErr != nil {
		return nil, s.f.execErr
	}
	r := s.f.rows
	if r == nil {
		r = &fakeRows{cols: cols}
	}
	return r, nil
}

type fakeConn struct{ f *fake }

func (c fakeConn) Prepare(q string) (driver.Stmt, error) { return &fakeStmt{c.f, q}, nil }
func (c fakeConn) Close() error                          { return nil }
func (c fakeConn) Begin() (driver.Tx, error) {
	return nil, errors.New("sqlaudit_test: no transactions")
}

type fakeDriver struct{}

func (fakeDriver) Open(dsn string) (driver.Conn, error) {
	fakesMu.Lock()
	defer fakesMu.Unlock()
	if f := fakes[dsn]; f != nil {
		return fakeConn{f}, nil
	}
	return nil, fmt.Errorf("sqlaudit_test: unknown dsn %q", dsn)
}

var (
	fakes   = map[string]*fake{}
	fakesMu sync.Mutex
	nextDSN int
)

// cols are the columns both List queries select; sqlaudit must scan exactly
// this order.
var cols = []string{"time", "type", "user_id", "login", "method", "session_id",
	"ip", "user_agent", "reason", "action", "target", "route", "status", "detail"}

func init() { sql.Register("sqlauditfake", fakeDriver{}) }

func newDB(t *testing.T) (*sql.DB, *fake) {
	t.Helper()
	fakesMu.Lock()
	nextDSN++
	dsn := fmt.Sprintf("fake-%d", nextDSN)
	f := &fake{}
	fakes[dsn] = f
	fakesMu.Unlock()
	db, err := sql.Open("sqlauditfake", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, f
}

var when = time.Unix(1_000, 0).UTC()

// row builds one stored event with SQLite encodings: unix seconds and plain
// text; detail is the JSON column (nil means NULL).
func row(typ string, detail any) []driver.Value {
	return []driver.Value{int64(1_000), typ, "u1", "ana@example.com", "password", "aaaaaaaaaaa1",
		"203.0.113.9", "Agent/1", "", "http.post", "task:1", "POST /api/tasks/{id}", int64(201), detail}
}

func fullEvent() audit.Event {
	return audit.Event{
		Time: when, Type: audit.SignInOK, UserID: "u1", Login: "ana@example.com",
		Method: "password", SessionID: "aaaaaaaaaaa1", IP: "203.0.113.9",
		UserAgent: "Agent/1", Action: "http.post", Target: "task:1",
		Route: "POST /api/tasks/{id}", Status: 201,
	}
}

// -- tests -------------------------------------------------------------------

func TestSchemaPostgres(t *testing.T) {
	got := sqlaudit.Schema(sqlstore.Postgres, "audit_log")
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS audit_log",
		"time timestamptz NOT NULL",
		"type text NOT NULL",
		"user_id text NOT NULL DEFAULT ''",
		"status integer NOT NULL DEFAULT 0",
		"detail text", // JSON stored as plain text on both dialects
		"CREATE INDEX IF NOT EXISTS audit_log_user_time_idx ON audit_log (user_id, time)",
		"CREATE INDEX IF NOT EXISTS audit_log_target_time_idx ON audit_log (target, time)",
		"CREATE INDEX IF NOT EXISTS audit_log_time_idx ON audit_log (time)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("Postgres schema lacks %q:\n%s", want, got)
		}
	}
}

func TestSchemaSQLite(t *testing.T) {
	got := sqlaudit.Schema(sqlstore.SQLite, "trail")
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS trail",
		"time INTEGER NOT NULL",
		"detail text",
		"CREATE INDEX IF NOT EXISTS trail_time_idx ON trail (time)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("SQLite schema lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "timestamptz") {
		t.Errorf("SQLite schema carries Postgres types:\n%s", got)
	}
}

func TestRejectsUnsafeTableNames(t *testing.T) {
	bad := []string{"", "1audit", "Audit_Log", `aud"; DROP TABLE users; --`, "aud logs"}
	for _, name := range bad {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("New accepted table name %q; it must panic (it is interpolated into SQL)", name)
				}
			}()
			sqlaudit.New(nil, sqlstore.Postgres, name)
		}()
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Schema accepted table name %q", name)
				}
			}()
			sqlaudit.Schema(sqlstore.SQLite, name)
		}()
	}
	for _, good := range []string{"audit_log", "_trail2", "app_audit"} {
		if sqlaudit.Schema(sqlstore.Postgres, good) == "" {
			t.Errorf("Schema rejected valid table name %q", good)
		}
	}
}

func TestRecordSendsFullRow(t *testing.T) {
	db, f := newDB(t)
	st := sqlaudit.New(db, sqlstore.SQLite, "trail")
	ctx := context.Background()
	e := fullEvent()
	e.Detail = map[string]string{"b": "2", "mfa": "totp"}

	if err := st.Record(ctx, e); err != nil {
		t.Fatal(err)
	}
	c := f.lastCall(t)
	if !strings.HasPrefix(c.query, "INSERT INTO trail") || strings.Contains(c.query, "$1") {
		t.Errorf("SQLite INSERT wrong: %q", c.query)
	}
	if len(c.args) != 14 {
		t.Fatalf("args = %v, want the 14 stored columns", c.args)
	}
	if c.args[0] != e.Time.Unix() { // unix seconds for SQLite
		t.Errorf("time arg = %v, want %d", c.args[0], e.Time.Unix())
	}
	wantJSON := `{"b":"2","mfa":"totp"}` // keys sorted: stable trail rows
	if c.args[13] != wantJSON {
		t.Errorf("detail arg = %v, want %s", c.args[13], wantJSON)
	}

	// Postgres keeps time.Time and $n placeholders.
	db2, f2 := newDB(t)
	pg := sqlaudit.New(db2, sqlstore.Postgres, "trail")
	if err := pg.Record(ctx, e); err != nil {
		t.Fatal(err)
	}
	c = f2.lastCall(t)
	if !strings.Contains(c.query, "$14") || fmt.Sprint(c.args[0]) != fmt.Sprint(when) {
		t.Errorf("Postgres INSERT wrong: %q args=%v", c.query, c.args)
	}

	// Empty Detail stores NULL and never breaks the insert.
	db3, f3 := newDB(t)
	noDetail := sqlaudit.New(db3, sqlstore.SQLite, "trail")
	if err := noDetail.Record(ctx, fullEvent()); err != nil {
		t.Fatal(err)
	}
	if got := f3.lastCall(t).args[13]; got != nil {
		t.Errorf("empty detail arg = %v, want NULL", got)
	}
}

func TestRecordDatabaseError(t *testing.T) {
	db, f := newDB(t)
	f.execErr = errors.New("disk full")
	err := sqlaudit.New(db, sqlstore.SQLite, "trail").Record(context.Background(), fullEvent())
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("Record error = %v, want the database's complaint", err)
	}
}

func TestListUserSQL(t *testing.T) {
	db, f := newDB(t)
	st := sqlaudit.New(db, sqlstore.SQLite, "trail")
	ctx := context.Background()

	if _, err := st.ListUser(ctx, "u1", nil, 20); err != nil {
		t.Fatal(err)
	}
	c := f.lastCall(t)
	if !strings.Contains(c.query, "WHERE user_id = ?") || !strings.Contains(c.query, "ORDER BY time DESC LIMIT ?") {
		t.Errorf("SQLite ListUser wrong: %q", c.query)
	}
	if len(c.args) != 2 || c.args[0] != "u1" || c.args[1] != int64(20) {
		t.Errorf("args = %v, want [u1 20]", c.args)
	}

	// No limit: no LIMIT clause at all.
	if _, err := st.ListUser(ctx, "u1", nil, 0); err != nil {
		t.Fatal(err)
	}
	if c = f.lastCall(t); strings.Contains(c.query, "LIMIT") || len(c.args) != 1 {
		t.Errorf("limit<=0 must drop the clause: %q args=%v", c.query, c.args)
	}

	// Postgres with a type filter numbers placeholders across both clauses.
	db2, f2 := newDB(t)
	pg := sqlaudit.New(db2, sqlstore.Postgres, "trail")
	if _, err := pg.ListUser(ctx, "u1", []string{audit.SignInOK, audit.SignOut}, 10); err != nil {
		t.Fatal(err)
	}
	c = f2.lastCall(t)
	if !strings.Contains(c.query, "user_id = $1") || !strings.Contains(c.query, "type IN ($2, $3)") ||
		!strings.Contains(c.query, "LIMIT $4") {
		t.Errorf("Postgres ListUser wrong: %q", c.query)
	}
	if fmt.Sprint(c.args) != fmt.Sprint([]driver.Value{"u1", audit.SignInOK, audit.SignOut, int64(10)}) {
		t.Errorf("args = %v, want [u1 signin.ok signout 10]", c.args)
	}
}

func TestListUserScansRows(t *testing.T) {
	db, f := newDB(t)
	f.rows = &fakeRows{cols: cols, vals: [][]driver.Value{
		row(audit.SignOut, nil),
		row(audit.SignInOK, `{"mfa":"totp"}`),
	}}
	st := sqlaudit.New(db, sqlstore.SQLite, "trail")

	got, err := st.ListUser(context.Background(), "u1", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d events, want the two rows back: %+v", len(got), got)
	}
	e := got[1]
	want := fullEvent()
	want.Type = audit.SignInOK
	want.Detail = map[string]string{"mfa": "totp"}
	if fmt.Sprint(e) != fmt.Sprint(want) {
		t.Errorf("scanned event =\n%+v\nwant\n%+v", e, want)
	}
	if got[0].Detail != nil {
		t.Errorf("NULL detail scanned as %v, want nil", got[0].Detail)
	}
}

func TestListTargetSQL(t *testing.T) {
	db, f := newDB(t)
	st := sqlaudit.New(db, sqlstore.SQLite, "trail")
	if _, err := st.ListTarget(context.Background(), "task:123", 5); err != nil {
		t.Fatal(err)
	}
	c := f.lastCall(t)
	// user_id may be SELECTed (events keep their author) but must not filter.
	if !strings.Contains(c.query, "WHERE target = ?") || strings.Contains(c.query, "user_id =") ||
		!strings.Contains(c.query, "ORDER BY time DESC LIMIT ?") {
		t.Errorf("ListTarget wrong: %q", c.query)
	}
	if len(c.args) != 2 || c.args[0] != "task:123" || c.args[1] != int64(5) {
		t.Errorf("args = %v, want [task:123 5]", c.args)
	}

	db2, f2 := newDB(t)
	if _, err := sqlaudit.New(db2, sqlstore.Postgres, "trail").ListTarget(context.Background(), "task:1", 0); err != nil {
		t.Fatal(err)
	}
	if c = f2.lastCall(t); !strings.Contains(c.query, "target = $1") || strings.Contains(c.query, "LIMIT") {
		t.Errorf("Postgres ListTarget wrong: %q", c.query)
	}
}

func TestDeleteBefore(t *testing.T) {
	db, f := newDB(t)
	f.affected = 3
	st := sqlaudit.New(db, sqlstore.SQLite, "trail")

	n, err := st.DeleteBefore(context.Background(), when)
	if err != nil || n != 3 {
		t.Fatalf("DeleteBefore = %d, %v; want 3 deleted", n, err)
	}
	c := f.lastCall(t)
	if c.query != "DELETE FROM trail WHERE time < ?" || c.args[0] != when.Unix() {
		t.Errorf("SQLite delete wrong: %q args=%v", c.query, c.args)
	}

	db2, f2 := newDB(t)
	f2.execErr = errors.New("locked")
	if _, err := sqlaudit.New(db2, sqlstore.Postgres, "trail").DeleteBefore(context.Background(), when); err == nil {
		t.Error("a failing DELETE must surface as an error")
	}
}

func TestListSQL(t *testing.T) {
	ctx := context.Background()
	since := time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)
	until := since.Add(time.Hour)
	full := audit.Filter{UserID: "u1", Types: []string{audit.SignInFailed, audit.ActivityType},
		Since: since, Until: until, Limit: 51, Offset: 100}

	for _, tc := range []struct {
		name  string
		d     sqlstore.Dialect
		f     audit.Filter
		query string
		args  []driver.Value
	}{
		{"nothing", sqlstore.SQLite, audit.Filter{}, "FROM trail ORDER BY time DESC", nil},
		{"sqlite full", sqlstore.SQLite, full,
			"FROM trail WHERE user_id = ? AND type IN (?, ?) AND time >= ? AND time < ? ORDER BY time DESC LIMIT ? OFFSET ?",
			[]driver.Value{"u1", audit.SignInFailed, audit.ActivityType, since.Unix(), until.Unix(), int64(51), int64(100)}},
		{"postgres full", sqlstore.Postgres, full,
			"FROM trail WHERE user_id = $1 AND type IN ($2, $3) AND time >= $4 AND time < $5 ORDER BY time DESC LIMIT $6 OFFSET $7",
			[]driver.Value{"u1", audit.SignInFailed, audit.ActivityType, since, until, int64(51), int64(100)}},
		{"sqlite offset only", sqlstore.SQLite, audit.Filter{Offset: 5},
			"FROM trail ORDER BY time DESC LIMIT -1 OFFSET ?", []driver.Value{int64(5)}},
		{"postgres offset only", sqlstore.Postgres, audit.Filter{Offset: 5},
			"FROM trail ORDER BY time DESC LIMIT ALL OFFSET $1", []driver.Value{int64(5)}},
	} {
		db, f := newDB(t)
		if _, err := sqlaudit.New(db, tc.d, "trail").List(ctx, tc.f); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		c := f.lastCall(t)
		if !strings.HasSuffix(c.query, tc.query) || !strings.HasPrefix(c.query, "SELECT time, type,") {
			t.Errorf("%s: query %q, want it to end %q", tc.name, c.query, tc.query)
		}
		if fmt.Sprint(c.args) != fmt.Sprint(tc.args) {
			t.Errorf("%s: args %v, want %v", tc.name, c.args, tc.args)
		}
	}
}
