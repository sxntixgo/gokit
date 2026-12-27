// Package sqlaccounts keeps accounts, their passwords and the registration
// switch in SQLite tables, for an app that has no users table of its own.
//
//	db.ExecContext(ctx, sqlaccounts.Schema("accounts"))    // in a migration; New makes no tables
//	db.ExecContext(ctx, sqlaccounts.SchemaSSO("accounts")) // in the next one (the SSO links)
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

// SchemaSSO returns the statements that come after Schema's: the verified e-mail
// of each account and the identity provider subjects linked to it (table_sso).
// Run it once, in its own migration: SQLite can't add a column twice.
func SchemaSSO(table string) string {
	checkTable(table)
	return fmt.Sprintf(`ALTER TABLE %[1]s ADD COLUMN email text NOT NULL DEFAULT '';
CREATE UNIQUE INDEX IF NOT EXISTS %[1]s_email ON %[1]s (email) WHERE email <> '';
CREATE TABLE IF NOT EXISTS %[1]s_sso (
	subject text PRIMARY KEY,
	account_id text NOT NULL REFERENCES %[1]s (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS %[1]s_sso_account ON %[1]s_sso (account_id);`, table)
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

const columns = "id, login, email, name, role, status, sso, created_at, password_hash"

func (s *Store) scan(row interface{ Scan(...any) error }) (accounts.Account, string, error) {
	var a accounts.Account
	var hash string
	var created int64 // unix seconds, like sqlstore's
	err := row.Scan(&a.ID, &a.Login, &a.Email, &a.Name, &a.Role, &a.Status, &a.SSO, &created, &hash)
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

// Delete implements accounts.Store; the subjects linked to the account go too
// (without relying on SQLite's foreign_keys switch).
func (s *Store) Delete(ctx context.Context, id string) error {
	if _, err := s.db.ExecContext(ctx, s.q("DELETE FROM %s_sso WHERE account_id = ?"), id); err != nil {
		return fmt.Errorf("sqlaccounts: %w", err)
	}
	return s.one(ctx, "DELETE FROM %s WHERE id = ?", id)
}

// BySubject implements accounts.LocalStore.
func (s *Store) BySubject(ctx context.Context, subject string) (accounts.Account, error) {
	a, _, err := s.scan(s.db.QueryRowContext(ctx, s.q("SELECT "+columns+" FROM %s WHERE id = (SELECT account_id FROM %s_sso WHERE subject = ?)"), subject))
	return a, err
}

// ByEmail implements accounts.LocalStore.
func (s *Store) ByEmail(ctx context.Context, email string) (accounts.Account, error) {
	if email == "" {
		return accounts.Account{}, accounts.ErrNotFound
	}
	a, _, err := s.scan(s.db.QueryRowContext(ctx, s.q("SELECT "+columns+" FROM %s WHERE email = ?"), email))
	return a, err
}

// Link implements accounts.LocalStore, in one transaction.
func (s *Store) Link(ctx context.Context, subject, id, email string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlaccounts: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // no-op once committed
	var one int
	switch err := tx.QueryRowContext(ctx, s.q("SELECT 1 FROM %s WHERE id = ?"), id).Scan(&one); {
	case errors.Is(err, sql.ErrNoRows):
		return accounts.ErrNotFound
	case err != nil:
		return fmt.Errorf("sqlaccounts: %w", err)
	}
	steps := []struct {
		query string
		args  []any
	}{
		{"INSERT INTO %s_sso (subject, account_id) VALUES (?, ?) ON CONFLICT (subject) DO UPDATE SET account_id = excluded.account_id", []any{subject, id}},
	}
	if email != "" {
		steps = append(steps,
			struct {
				query string
				args  []any
			}{"UPDATE %s SET email = '' WHERE email = ? AND id <> ?", []any{email, id}},
			struct {
				query string
				args  []any
			}{"UPDATE %s SET email = ? WHERE id = ?", []any{email, id}})
	}
	for _, st := range steps {
		if _, err := tx.ExecContext(ctx, s.q(st.query), st.args...); err != nil {
			return fmt.Errorf("sqlaccounts: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlaccounts: %w", err)
	}
	return nil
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
	res, err := s.db.ExecContext(ctx, s.q("INSERT INTO %s ("+columns+") SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE "+where+" ON CONFLICT DO NOTHING"),
		a.ID, a.Login, a.Email, a.Name, string(a.Role), string(a.Status), a.SSO, a.Created.Unix(), hash)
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
