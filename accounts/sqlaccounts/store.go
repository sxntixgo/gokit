// Package sqlaccounts keeps accounts, their passwords and the registration
// switch in two SQLite tables, for an app that has no users table of its own.
//
//	db.ExecContext(ctx, sqlaccounts.Schema("accounts")) // in a migration; New makes no tables
//	store := sqlaccounts.New(db, "accounts")
package sqlaccounts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sxntixgo/gokit/accounts"
	"github.com/sxntixgo/gokit/setup"
)

var tableShape = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,50}$`)

func checkTable(name string) {
	if !tableShape.MatchString(name) { // the one place a name reaches SQL: a coding mistake, not input
		panic(fmt.Sprintf("sqlaccounts: unsafe table name %q", name))
	}
}

// Schema returns the statements that make table and table_registration.
func Schema(table string) string {
	checkTable(table)
	return fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %[1]s (
	id text PRIMARY KEY,
	login text NOT NULL UNIQUE,
	name text NOT NULL DEFAULT '',
	password_hash text NOT NULL DEFAULT '',
	role text NOT NULL CHECK (role IN ('user', 'admin')),
	status text NOT NULL CHECK (status IN ('active', 'waiting', 'off')),
	sso boolean NOT NULL DEFAULT false,
	created_at integer NOT NULL
);
CREATE TABLE IF NOT EXISTS %[1]s_registration (
	id integer PRIMARY KEY CHECK (id = 1),
	is_open boolean NOT NULL
);`, table)
}

// Store is an accounts.LocalStore, safe for concurrent use.
type Store struct {
	db    *sql.DB
	table string
}

var _ accounts.LocalStore = (*Store)(nil)

// New returns a Store over tables that Schema made.
func New(db *sql.DB, table string) *Store {
	checkTable(table)
	return &Store{db: db, table: table}
}

// q writes the table's name for %s.
func (s *Store) q(query string) string { return strings.ReplaceAll(query, "%s", s.table) }

const columns = "id, login, name, role, status, sso, created_at, password_hash"

func (s *Store) scan(row interface{ Scan(...any) error }) (accounts.Account, string, error) {
	var a accounts.Account
	var hash string
	var created int64 // unix seconds, like sqlstore's
	err := row.Scan(&a.ID, &a.Login, &a.Name, &a.Role, &a.Status, &a.SSO, &created, &hash)
	a.Created = time.Unix(created, 0).UTC()
	if errors.Is(err, sql.ErrNoRows) {
		return accounts.Account{}, "", accounts.ErrNotFound
	}
	if err != nil {
		return accounts.Account{}, "", fmt.Errorf("sqlaccounts: %w", err)
	}
	return a, hash, nil
}

// List implements accounts.Store.
func (s *Store) List(ctx context.Context) ([]accounts.Account, error) {
	rows, err := s.db.QueryContext(ctx, s.q("SELECT "+columns+" FROM %s ORDER BY created_at, id"))
	if err != nil {
		return nil, fmt.Errorf("sqlaccounts: %w", err)
	}
	defer rows.Close()
	var list []accounts.Account
	for rows.Next() {
		a, _, err := s.scan(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, a)
	}
	return list, rows.Err()
}

// Get implements accounts.Store.
func (s *Store) Get(ctx context.Context, id string) (accounts.Account, error) {
	a, _, err := s.scan(s.db.QueryRowContext(ctx, s.q("SELECT "+columns+" FROM %s WHERE id = ?"), id))
	return a, err
}

// ByLogin implements accounts.LocalStore.
func (s *Store) ByLogin(ctx context.Context, login string) (accounts.Account, string, error) {
	return s.scan(s.db.QueryRowContext(ctx, s.q("SELECT "+columns+" FROM %s WHERE login = ?"), login))
}

// SetRole implements accounts.Store.
func (s *Store) SetRole(ctx context.Context, id string, role accounts.Role) error {
	return s.one(ctx, "UPDATE %s SET role = ? WHERE id = ?", string(role), id)
}

// SetStatus implements accounts.Store.
func (s *Store) SetStatus(ctx context.Context, id string, status accounts.Status) error {
	return s.one(ctx, "UPDATE %s SET status = ? WHERE id = ?", string(status), id)
}

// Delete implements accounts.Store.
func (s *Store) Delete(ctx context.Context, id string) error {
	return s.one(ctx, "DELETE FROM %s WHERE id = ?", id)
}

func (s *Store) one(ctx context.Context, query string, args ...any) error {
	res, err := s.db.ExecContext(ctx, s.q(query), args...)
	if err != nil {
		return fmt.Errorf("sqlaccounts: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("sqlaccounts: %w", err)
	} else if n == 0 {
		return accounts.ErrNotFound
	}
	return nil
}

// Create implements accounts.LocalStore.
func (s *Store) Create(ctx context.Context, a accounts.Account, hash string) error {
	n, err := s.insert(ctx, "true", a, hash)
	if err == nil && n == 0 {
		return accounts.ErrTaken
	}
	return err
}

const localAdmins = "SELECT 1 FROM %s WHERE role = 'admin' AND status = 'active' AND password_hash <> ''"

// CreateFirstAdmin implements accounts.LocalStore: the check and the insert are one statement.
func (s *Store) CreateFirstAdmin(ctx context.Context, a accounts.Account, hash string) error {
	n, err := s.insert(ctx, "NOT EXISTS ("+localAdmins+")", a, hash)
	if err != nil || n == 1 {
		return err
	}
	var one int
	switch err := s.db.QueryRowContext(ctx, s.q(localAdmins+" LIMIT 1")).Scan(&one); {
	case errors.Is(err, sql.ErrNoRows):
		return accounts.ErrTaken
	case err != nil:
		return fmt.Errorf("sqlaccounts: %w", err)
	}
	return setup.ErrDone
}

func (s *Store) insert(ctx context.Context, where string, a accounts.Account, hash string) (int64, error) {
	res, err := s.db.ExecContext(ctx, s.q("INSERT INTO %s ("+columns+") SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE "+where+" ON CONFLICT DO NOTHING"),
		a.ID, a.Login, a.Name, string(a.Role), string(a.Status), a.SSO, a.Created.Unix(), hash)
	if err != nil {
		return 0, fmt.Errorf("sqlaccounts: %w", err)
	}
	return res.RowsAffected()
}

// RegistrationOpen implements accounts.Store.
func (s *Store) RegistrationOpen(ctx context.Context) (bool, error) {
	open := true
	err := s.db.QueryRowContext(ctx, s.q("SELECT is_open FROM %s_registration WHERE id = 1")).Scan(&open)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("sqlaccounts: %w", err)
	}
	return open, nil
}

// SetRegistrationOpen implements accounts.Store.
func (s *Store) SetRegistrationOpen(ctx context.Context, open bool) error {
	_, err := s.db.ExecContext(ctx, s.q("INSERT INTO %s_registration (id, is_open) VALUES (1, ?) ON CONFLICT (id) DO UPDATE SET is_open = excluded.is_open"), open)
	if err != nil {
		return fmt.Errorf("sqlaccounts: %w", err)
	}
	return nil
}
