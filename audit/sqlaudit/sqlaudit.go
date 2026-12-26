// Package sqlaudit stores audit events in a SQL database through
// database/sql, sharing session/sqlstore's Dialect switch: Postgres gets
// $n placeholders and timestamptz, SQLite gets ? and unix-second INTEGERs.
//
// Set the table up once from Schema's output:
//
//	db.ExecContext(ctx, sqlaudit.Schema(sqlstore.Postgres, "audit_log"))
//	trail := sqlaudit.New(db, sqlstore.Postgres, "audit_log")
//	session.Manager gets `Audit: trail` and the app calls it directly too —
//	Store is an audit.Sink plus the read side screens need.
//
// Detail travels as a JSON TEXT column (keys sorted, so rows are stable);
// reads decode it back into Event.Detail.
package sqlaudit

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/sxntixgo/gokit/audit"
	"github.com/sxntixgo/gokit/session/sqlstore"
)

// columns are the stored fields in scan order; time comes first so every
// index name below reads like its column pair.
const columns = "time, type, user_id, login, method, session_id, ip, user_agent, reason, action, target, route, status, detail"

// checkTable guards the one place a table name reaches SQL (same rule as
// sqlstore: lowercase identifiers only). New and Schema panic otherwise — a
// wrong name is a coding mistake, not runtime input.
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
		panic("sqlaudit: unsafe table name " + fmt.Sprintf("%q", name))
	}
}

// schema is DDL both dialects accept; only the time column type varies. The
// indexes carry the table's name so several trails may coexist; text columns
// stay unbounded on purpose — audit.Activity already caps what it writes and
// a trail row must never fail to insert over a long field.
const schema = `CREATE TABLE IF NOT EXISTS %[1]s (
	time %[2]s NOT NULL,
	type text NOT NULL,
	user_id text NOT NULL DEFAULT '',
	login text NOT NULL DEFAULT '',
	method text NOT NULL DEFAULT '',
	session_id text NOT NULL DEFAULT '',
	ip text NOT NULL DEFAULT '',
	user_agent text NOT NULL DEFAULT '',
	reason text NOT NULL DEFAULT '',
	action text NOT NULL DEFAULT '',
	target text NOT NULL DEFAULT '',
	route text NOT NULL DEFAULT '',
	status integer NOT NULL DEFAULT 0,
	detail text
);

CREATE INDEX IF NOT EXISTS %[1]s_user_time_idx ON %[1]s (user_id, time);
CREATE INDEX IF NOT EXISTS %[1]s_target_time_idx ON %[1]s (target, time);
CREATE INDEX IF NOT EXISTS %[1]s_time_idx ON %[1]s (time);`

// Schema returns the CREATE TABLE and index statements for table, ready to
// paste into a migration. It panics unless checkTable accepts table.
func Schema(d sqlstore.Dialect, table string) string {
	checkTable(table)
	ts := "timestamptz"
	if d == sqlstore.SQLite {
		ts = "INTEGER"
	}
	return fmt.Sprintf(schema, table, ts)
}

// Store is an audit.Sink backed by a SQL table; it is safe for concurrent
// use (like *sql.DB). Create the table with Schema first — New never touches
// the schema itself.
type Store struct {
	db    *sql.DB
	d     sqlstore.Dialect
	table string
}

var _ audit.Sink = (*Store)(nil)

// New returns a Store writing to table through db using dialect d. It panics
// unless checkTable accepts table.
func New(db *sql.DB, d sqlstore.Dialect, table string) *Store {
	checkTable(table)
	return &Store{db: db, d: d, table: table}
}

// ph renders the i-th placeholder for the dialect.
func (s *Store) ph(i int) string {
	if s.d == sqlstore.SQLite {
		return "?"
	}
	return fmt.Sprintf("$%d", i)
}

// timeArg encodes a timestamp for the dialect, exactly like sqlstore.
func (s *Store) timeArg(t time.Time) any {
	if s.d == sqlstore.SQLite {
		return t.Unix() // whole seconds: what an INTEGER column round-trips
	}
	return t
}

// Record stores one event. Detail becomes a JSON document (NULL when empty);
// nothing else is rewritten — sanitization is audit.Activity's job, so a
// hand-built event lands as written.
func (s *Store) Record(ctx context.Context, e audit.Event) error {
	insert := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", s.table, columns,
		s.ph(1)+","+s.ph(2)+","+s.ph(3)+","+s.ph(4)+","+s.ph(5)+","+s.ph(6)+","+s.ph(7)+","+
			s.ph(8)+","+s.ph(9)+","+s.ph(10)+","+s.ph(11)+","+s.ph(12)+","+s.ph(13)+","+s.ph(14))
	_, err := s.db.ExecContext(ctx, insert,
		s.timeArg(e.Time), e.Type, e.UserID, e.Login, e.Method, e.SessionID,
		e.IP, e.UserAgent, e.Reason, e.Action, e.Target, e.Route, e.Status, detailArg(e.Detail))
	if err != nil {
		return fmt.Errorf("sqlaudit: recording %s event: %w", e.Type, err)
	}
	return nil
}

// detailArg encodes Detail as JSON; json.Marshal sorts map keys, so trail
// rows are byte-stable. An empty map is NULL — there is nothing to show.
func detailArg(d map[string]string) any {
	if len(d) == 0 {
		return nil
	}
	b, err := json.Marshal(d) // a map[string]string cannot fail to marshal
	if err != nil {
		return nil
	}
	return string(b)
}

// ListUser returns one user's events newest first; types nil means all
// types, limit <= 0 means no cap. See the audittest.Store contract.
func (s *Store) ListUser(ctx context.Context, userID string, types []string, limit int) ([]audit.Event, error) {
	q := fmt.Sprintf("SELECT %s FROM %s WHERE user_id = %s", columns, s.table, s.ph(1))
	args := []any{userID}
	n := 2
	if len(types) > 0 {
		q += " AND type IN ("
		for i, t := range types {
			if i > 0 {
				q += ", "
			}
			q += s.ph(n)
			n++
			args = append(args, t)
		}
		q += ")"
	}
	q += " ORDER BY time DESC"
	if limit > 0 {
		q += " LIMIT " + s.ph(n)
		args = append(args, limit)
	}
	return s.query(ctx, q, args...)
}

// ListTarget answers "who changed task:123?": events for that exact target,
// newest first; limit <= 0 means no cap.
func (s *Store) ListTarget(ctx context.Context, target string, limit int) ([]audit.Event, error) {
	q := fmt.Sprintf("SELECT %s FROM %s WHERE target = %s ORDER BY time DESC", columns, s.table, s.ph(1))
	args := []any{target}
	if limit > 0 {
		q += " LIMIT " + s.ph(2)
		args = append(args, limit)
	}
	return s.query(ctx, q, args...)
}

// List answers an activity screen: events matching f, newest first. Paging
// is Limit and Offset under a fixed f.Until (audit.ListHandler pins one), so
// rows recorded meanwhile don't shift the pages.
func (s *Store) List(ctx context.Context, f audit.Filter) ([]audit.Event, error) {
	var (
		where []string
		args  []any
	)
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, s.ph(len(args))))
	}
	if f.UserID != "" {
		add("user_id = %s", f.UserID)
	}
	if len(f.Types) > 0 {
		ph := make([]string, len(f.Types))
		for i, t := range f.Types {
			args = append(args, t)
			ph[i] = s.ph(len(args))
		}
		where = append(where, "type IN ("+strings.Join(ph, ", ")+")")
	}
	if !f.Since.IsZero() {
		add("time >= %s", s.timeArg(f.Since))
	}
	if !f.Until.IsZero() {
		add("time < %s", s.timeArg(f.Until))
	}
	q := fmt.Sprintf("SELECT %s FROM %s", columns, s.table)
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY time DESC"
	if f.Limit > 0 {
		args = append(args, f.Limit)
		q += " LIMIT " + s.ph(len(args))
	}
	if f.Offset > 0 {
		if f.Limit <= 0 { // SQLite wants a LIMIT before OFFSET; -1 / ALL mean none
			if s.d == sqlstore.SQLite {
				q += " LIMIT -1"
			} else {
				q += " LIMIT ALL"
			}
		}
		args = append(args, f.Offset)
		q += " OFFSET " + s.ph(len(args))
	}
	return s.query(ctx, q, args...)
}

// DeleteBefore drops events strictly older than t and reports how many went;
// point it at a nightly job with the app's retention window.
func (s *Store) DeleteBefore(ctx context.Context, t time.Time) (int, error) {
	q := fmt.Sprintf("DELETE FROM %s WHERE time < %s", s.table, s.ph(1))
	res, err := s.db.ExecContext(ctx, q, s.timeArg(t))
	if err != nil {
		return 0, fmt.Errorf("sqlaudit: trimming trail: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("sqlaudit: counting trimmed rows: %w", err)
	}
	return int(n), nil
}

func (s *Store) query(ctx context.Context, q string, args ...any) ([]audit.Event, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlaudit: reading trail: %w", err)
	}
	defer rows.Close() //nolint:errcheck // the loop's error wins; this one cannot help
	var out []audit.Event
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, fmt.Errorf("sqlaudit: reading a trail row: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlaudit: reading trail: %w", err)
	}
	return out, nil
}

// rowScanner is the part of *sql.Rows scanning needs.
type rowScanner interface {
	Scan(dest ...any) error
}

func scanEvent(sc rowScanner) (audit.Event, error) {
	var (
		e          audit.Event
		ts         any
		status     int64
		jsonDetail sql.NullString // detail is a nullable TEXT column
	)
	err := sc.Scan(&ts, &e.Type, &e.UserID, &e.Login, &e.Method, &e.SessionID,
		&e.IP, &e.UserAgent, &e.Reason, &e.Action, &e.Target, &e.Route, &status, &jsonDetail)
	if err != nil {
		return audit.Event{}, err
	}
	switch t := ts.(type) {
	case time.Time: // Postgres driver
		e.Time = t.UTC()
	case int64: // SQLite unix seconds
		e.Time = time.Unix(t, 0).UTC()
	default:
		return audit.Event{}, fmt.Errorf("sqlaudit: cannot read %T as a timestamp", ts)
	}
	e.Status = int(status)
	if jsonDetail.Valid && jsonDetail.String != "" {
		if err := json.Unmarshal([]byte(jsonDetail.String), &e.Detail); err != nil {
			return audit.Event{}, fmt.Errorf("sqlaudit: detail %q is not valid JSON: %w", jsonDetail.String, err)
		}
	}
	return e, nil
}
