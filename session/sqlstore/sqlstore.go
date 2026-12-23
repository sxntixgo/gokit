// Package sqlstore keeps sessions in any database/sql database — Postgres or
// SQLite today — as rows of one table you own. Build it over your app's
// existing *sql.DB:
//
//	st := sqlstore.New(db, sqlstore.Postgres, "sessions")
//	m := session.New(session.Config{Store: st})
//
// Schema prints the CREATE TABLE (and indexes) for the dialect; run it in a
// migration — Store methods never create tables. Ids are the SHA-256 hashes
// session hands out, so this database never sees a usable token either.
package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/sxntixgo/gokit/session"
)

// Dialect selects the SQL flavor and how timestamps are stored: Postgres
// keeps native timestamptz values, SQLite unix seconds in INTEGER columns.
type Dialect int

const (
	Postgres Dialect = iota // $n placeholders, bytea, timestamptz
	SQLite                  // ? placeholders, blob, unix-second INTEGERs
)

// checkTable guards the one place a table name reaches SQL: callers may only
// name lowercase identifiers ([a-z_][a-z0-9_]*, at most 63 bytes), so the
// interpolation below cannot carry statements. New and Schema panic on
// anything else — a wrong name is a coding mistake, not runtime input.
func checkTable(name string) {
	bad := name == "" || len(name) > 63
	if !bad {
		for i := range len(name) {
			c := name[i]
			letters := c >= 'a' && c <= 'z' || c == '_' || (i > 0 && c >= '0' && c <= '9')
			if !letters {
				bad = true
				break
			}
		}
	}
	if bad {
		panic("sqlstore: unsafe table name " + fmt.Sprintf("%q", name))
	}
}

// schema is DDL both dialects accept; only the two column types vary. The
// indexes carry the table's name, so several session tables may coexist.
const schema = `CREATE TABLE IF NOT EXISTS %[1]s (
	id text PRIMARY KEY,
	user_id text NOT NULL,
	device text NOT NULL DEFAULT '',
	data %[2]s,
	created_at %[3]s NOT NULL,
	last_seen %[3]s NOT NULL,
	expires_at %[3]s NOT NULL
);

CREATE INDEX IF NOT EXISTS %[1]s_user_id_idx ON %[1]s (user_id);
CREATE INDEX IF NOT EXISTS %[1]s_expires_at_idx ON %[1]s (expires_at);`

// Schema returns the CREATE TABLE and index statements for table, ready to
// paste into a migration. It panics unless checkTable accepts table.
func Schema(d Dialect, table string) string {
	checkTable(table)
	data, ts := "bytea", "timestamptz"
	if d == SQLite {
		data, ts = "blob", "INTEGER"
	}
	return fmt.Sprintf(schema, table, data, ts)
}

// Store implements session.Store on a database/sql database. It is safe for
// concurrent use (like *sql.DB).
type Store struct {
	db *sql.DB
	d  Dialect
	q  queries
}

type queries struct {
	create        string
	get           string
	touch         string
	setData       string
	del           string
	delUser       string
	delUserExcept string
	delExpired    string
	listUser      string
}

// New returns a Store writing to table through db. It panics unless checkTable
// accepts table; call Schema and run its output before using the Store — New
// never touches the schema itself.
func New(db *sql.DB, d Dialect, table string) *Store {
	checkTable(table)
	ph := func(i int) string { // placeholder style per dialect
		if d == SQLite {
			return "?"
		}
		return fmt.Sprintf("$%d", i)
	}
	in := " (id, user_id, device, data, created_at, last_seen, expires_at) VALUES ("
	sel := "user_id, device, data, created_at, last_seen, expires_at"
	q := queries{
		create:  fmt.Sprintf("INSERT INTO %s%s%s, %s, %s, %s, %s, %s, %s)", table, in, ph(1), ph(2), ph(3), ph(4), ph(5), ph(6), ph(7)),
		get:     fmt.Sprintf("SELECT %s FROM %s WHERE id = %s", sel, table, ph(1)),
		touch:   fmt.Sprintf("UPDATE %s SET last_seen = %s, expires_at = %s WHERE id = %s", table, ph(1), ph(2), ph(3)),
		setData: fmt.Sprintf("UPDATE %s SET data = %s WHERE id = %s", table, ph(1), ph(2)),

		del:           fmt.Sprintf("DELETE FROM %s WHERE id = %s", table, ph(1)),
		delUser:       fmt.Sprintf("DELETE FROM %s WHERE user_id = %s", table, ph(1)),
		delUserExcept: fmt.Sprintf("DELETE FROM %s WHERE user_id = %s AND id <> %s", table, ph(1), ph(2)),
		delExpired:    fmt.Sprintf("DELETE FROM %s WHERE expires_at <= %s", table, ph(1)), // due exactly now counts as expired
		listUser:      fmt.Sprintf("SELECT id, %s FROM %s WHERE user_id = %s ORDER BY last_seen DESC", sel, table, ph(1)),
	}
	return &Store{db: db, d: d, q: q}
}

// timeArg encodes a timestamp for the dialect.
func (s *Store) timeArg(t time.Time) any {
	if s.d == SQLite {
		return t.Unix() // whole seconds: what an INTEGER column round-trips
	}
	return t
}

// checkLimits keeps session's field caps out of the database; callers see a
// plain error, never a driver complaint about column widths.
func checkLimits(device string, data []byte) error {
	if len(device) > session.MaxDeviceLen {
		return fmt.Errorf("sqlstore: %d-byte device label exceeds the %d limit", len(device), session.MaxDeviceLen)
	}
	if len(data) > session.MaxDataLen {
		return fmt.Errorf("sqlstore: %d-byte data blob exceeds the %d limit", len(data), session.MaxDataLen)
	}
	return nil
}

// dataArg stores an empty blob as SQL NULL, so Get returns nil rather than a
// zero-length slice that differs per driver.
func dataArg(data []byte) any {
	if len(data) == 0 {
		return nil
	}
	return data
}

// Create inserts s. See session.Store.
func (s *Store) Create(ctx context.Context, se session.Session) error {
	if err := checkLimits(se.Device, se.Data); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, s.q.create, se.ID, se.UserID, se.Device, dataArg(se.Data),
		s.timeArg(se.CreatedAt), s.timeArg(se.LastSeen), s.timeArg(se.ExpiresAt))
	if err != nil {
		return fmt.Errorf("sqlstore: creating session: %w", err)
	}
	return nil
}

// scanner accepts both *sql.Row and *sql.Rows scan targets.
type scanner interface {
	Scan(dest ...any) error
}

// scanOne reads one row's columns (in the SELECT order of queries.get; withID
// adds the leading id column ListUser selects). A NULL data column scans as
// nil either way.
func (s *Store) scanOne(sc scanner, withID bool) (session.Session, error) {
	var (
		se                     session.Session
		data                   []byte
		created, seen, expires any
		dest                   = make([]any, 0, 7)
	)
	if withID {
		dest = append(dest, &se.ID)
	}
	dest = append(dest, &se.UserID, &se.Device, &data, &created, &seen, &expires)
	if err := sc.Scan(dest...); err != nil {
		return session.Session{}, err
	}
	var err error
	if se.CreatedAt, err = toTime(created); err != nil {
		return session.Session{}, err
	}
	if se.LastSeen, err = toTime(seen); err != nil {
		return session.Session{}, err
	}
	if se.ExpiresAt, err = toTime(expires); err != nil {
		return session.Session{}, err
	}
	se.Data = data
	return se, nil
}

// toTime decodes what either dialect hands back for a timestamp column.
func toTime(v any) (time.Time, error) {
	switch t := v.(type) {
	case time.Time: // Postgres driver
		return t.UTC(), nil
	case int64: // SQLite unix seconds
		return time.Unix(t, 0).UTC(), nil
	default:
		return time.Time{}, fmt.Errorf("sqlstore: cannot read %T as a timestamp", v)
	}
}

// Get returns the session stored under id. See session.Store.
func (s *Store) Get(ctx context.Context, id string) (session.Session, error) {
	row := s.db.QueryRowContext(ctx, s.q.get, id)
	se, err := s.scanOne(row, false)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return session.Session{}, fmt.Errorf("sqlstore: session %s: %w", id, session.ErrNotFound)
	case err != nil:
		return session.Session{}, fmt.Errorf("sqlstore: reading session: %w", err)
	}
	se.ID = id
	return se, nil
}

// Touch refreshes LastSeen and ExpiresAt. See session.Store.
func (s *Store) Touch(ctx context.Context, id string, lastSeen, expiresAt time.Time) error {
	if err := s.execAffecting(ctx, s.q.touch, s.timeArg(lastSeen), s.timeArg(expiresAt), id); err != nil {
		return fmt.Errorf("sqlstore: touching session %s: %w", id, err) // ErrNotFound passes through errors.Is
	}
	return nil
}

// SetData replaces the app blob. See session.Store.
func (s *Store) SetData(ctx context.Context, id string, data []byte) error {
	if err := checkLimits("", data); err != nil {
		return err
	}
	if err := s.execAffecting(ctx, s.q.setData, dataArg(data), id); err != nil {
		return fmt.Errorf("sqlstore: updating session %s: %w", id, err)
	}
	return nil
}

// execAffecting runs an UPDATE that must hit exactly the row addressed by the
// last argument, translating a no-op into ErrNotFound.
func (s *Store) execAffecting(ctx context.Context, query string, args ...any) error {
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("sqlstore: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 { // no row matched (or the driver cannot count): it is gone
		return session.ErrNotFound
	}
	return nil
}

// Delete removes a session; an absent one is not an error. See session.Store.
func (s *Store) Delete(ctx context.Context, id string) error {
	if _, err := s.db.ExecContext(ctx, s.q.del, id); err != nil {
		return fmt.Errorf("sqlstore: deleting session %s: %w", id, err)
	}
	return nil
}

// DeleteUser signs a user out everywhere. See session.Store.
func (s *Store) DeleteUser(ctx context.Context, userID string) (int, error) {
	return s.sweep(ctx, "signing out user", s.q.delUser, userID)
}

// DeleteUserExcept signs out everyone but keepID. See session.Store.
func (s *Store) DeleteUserExcept(ctx context.Context, userID, keepID string) (int, error) {
	return s.sweep(ctx, "signing out other sessions", s.q.delUserExcept, userID, keepID)
}

// DeleteExpired sweeps dead rows. See session.Store.
func (s *Store) DeleteExpired(ctx context.Context, now time.Time) (int, error) {
	return s.sweep(ctx, "sweeping expired sessions", s.q.delExpired, s.timeArg(now))
}

func (s *Store) sweep(ctx context.Context, what, query string, args ...any) (int, error) {
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("sqlstore: %s: %w", what, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("sqlstore: counting %s: %w", what, err)
	}
	return int(n), nil
}

// ListUser returns the user's live sessions for a "your devices" page; rows
// that Load would reject may appear until the next sweep. See session.Store.
func (s *Store) ListUser(ctx context.Context, userID string) ([]session.Session, error) {
	rows, err := s.db.QueryContext(ctx, s.q.listUser, userID)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: listing sessions: %w", err)
	}
	defer rows.Close() //nolint:errcheck // the loop's error wins; this one cannot help
	var out []session.Session
	for rows.Next() {
		se, err := s.scanOne(rows, true)
		if err != nil {
			return nil, fmt.Errorf("sqlstore: reading a listed session: %w", err)
		}
		out = append(out, se)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: listing sessions: %w", err)
	}
	return out, nil
}
