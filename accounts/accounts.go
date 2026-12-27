// Package accounts holds the rules every app shares about who may use it: two
// roles (user and admin), accounts that wait until an admin lets them in, and
// a switch for registration.
//
//	With SSO:    the identity provider's groups decide who gets in and as what
//	             (see rolemap). Nobody can register.
//	Without it:  people register, unless an admin turned that off, and wait
//	             until an admin accepts them.
//
// The app keeps its own users table and says how to read it with a Store. An
// app that has no table of its own uses sqlaccounts, which also keeps passwords
// (see Local).
//
//	m := accounts.New(accounts.Config{Store: store, SSO: func() bool { return sso.Provider() != nil },
//	    EndSessions: func(ctx context.Context, id string) error { _, err := sessions.EndUser(ctx, id); return err }})
//	mux.Handle("/api/admin/accounts", adminOnly(m.Handler("/api/admin/accounts", whoAsks)))
//	mux.Handle("/api/admin/accounts/", adminOnly(m.Handler("/api/admin/accounts", whoAsks)))
package accounts

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/sxntixgo/gokit/audit"
)

// Role is what an account may do.
type Role string

// The two roles: an admin can do all a user can, and manages the server too.
const (
	User  Role = "user"
	Admin Role = "admin"
)

// Status is whether an account may sign in.
type Status string

// Only an active account may sign in.
const (
	Active  Status = "active"
	Waiting Status = "waiting" // registered, and no admin accepted it yet
	Off     Status = "off"     // an admin turned it off
)

// Account is one person as the admin's screen shows them.
type Account struct {
	ID      string    `json:"id"`
	Login   string    `json:"login"`           // what they sign in with: a user name or an e-mail address
	Email   string    `json:"email,omitempty"` // verified by the identity provider; "" when it never gave one
	Name    string    `json:"name,omitempty"`
	Role    Role      `json:"role"`
	Status  Status    `json:"status"`
	SSO     bool      `json:"sso"` // the identity provider made it and sets its role
	Created time.Time `json:"created_at"`
}

// Errors whose text is safe to show to the person who asked.
var (
	ErrNotFound = errors.New("there is no such account")
	ErrSelf     = errors.New("you can't change your own account here")
	ErrNotAdmin = errors.New("only an admin may do this")
	ErrSSORole  = errors.New("the identity provider sets this account's role")
	ErrInvalid  = errors.New("an account is a user or an admin, and is active or off")

	ErrClosedBySSO = errors.New("sign in with single sign-on instead")
	ErrClosed      = errors.New("registration is closed")
	ErrWaiting     = errors.New("an admin has to accept your account first")
	ErrOff         = errors.New("this account is turned off")
)

// Store is the app's users table and one stored setting.
// accountstest.Conformance checks an implementation.
type Store interface {
	// List returns every account, oldest first.
	List(ctx context.Context) ([]Account, error)
	// Get returns ErrNotFound for an unknown id, as the setters and Delete do.
	Get(ctx context.Context, id string) (Account, error)
	SetRole(ctx context.Context, id string, role Role) error
	SetStatus(ctx context.Context, id string, status Status) error
	// Delete removes the account and all that belongs to it.
	Delete(ctx context.Context, id string) error
	// RegistrationOpen is true until somebody saves something else.
	RegistrationOpen(ctx context.Context) (bool, error)
	SetRegistrationOpen(ctx context.Context, open bool) error
}

// Config wires a Manager; only Store is required.
type Config struct {
	Store Store
	// SSO reports whether single sign-on is on right now; nil means never.
	SSO func() bool
	// EndSessions signs an account out everywhere, after it was turned off or deleted.
	EndSessions func(ctx context.Context, id string) error
	// Audit receives account.accepted, .role, .off, .on, .deleted and registration.changed.
	Audit audit.Sink
}

// Manager applies the rules. It is safe for concurrent use.
type Manager struct {
	cfg Config
	mu  sync.Mutex // one change at a time, so two admins can't demote each other at once
}

// New returns a Manager. It panics without a Store: that is a coding mistake.
func New(cfg Config) *Manager {
	if cfg.Store == nil {
		panic("accounts: Config.Store is required")
	}
	if cfg.SSO == nil {
		cfg.SSO = func() bool { return false }
	}
	return &Manager{cfg: cfg}
}

// Overview is what the admin's screen shows.
type Overview struct {
	Me           string    `json:"me"`   // the account that asks, "" when it isn't in the list
	Open         bool      `json:"open"` // the switch, whatever SSO says
	SSO          bool      `json:"sso"`  // on: nobody can register, whatever the switch says
	Accounts     []Account `json:"accounts"`
	WaitingCount int       `json:"waiting"`
}

// Overview returns every account and the switch, for the account actor.
func (m *Manager) Overview(ctx context.Context, actor string) (Overview, error) {
	list, err := m.cfg.Store.List(ctx)
	if err != nil {
		return Overview{}, err
	}
	open, err := m.cfg.Store.RegistrationOpen(ctx)
	if err != nil {
		return Overview{}, err
	}
	o := Overview{Open: open, SSO: m.cfg.SSO(), Accounts: list}
	if list == nil {
		o.Accounts = []Account{}
	}
	for _, a := range list {
		if a.ID == actor {
			o.Me = actor
		}
		if a.Status == Waiting {
			o.WaitingCount++
		}
	}
	return o, nil
}

// CanRegister says whether somebody may register now: nil, ErrClosedBySSO or
// ErrClosed. Accounts made this way start as Waiting users.
func (m *Manager) CanRegister(ctx context.Context) error {
	if m.cfg.SSO() {
		return ErrClosedBySSO
	}
	open, err := m.cfg.Store.RegistrationOpen(ctx)
	if err != nil {
		return err
	}
	if !open {
		return ErrClosed
	}
	return nil
}

// MaySignIn is nil for an active account, else ErrWaiting or ErrOff. Ask it
// only after the password or the provider's answer was right: it tells that the
// account exists.
func MaySignIn(s Status) error {
	switch s {
	case Active:
		return nil
	case Waiting:
		return ErrWaiting
	default:
		return ErrOff
	}
}

// SetRegistrationOpen turns registration on or off.
func (m *Manager) SetRegistrationOpen(ctx context.Context, actor string, open bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.stillAdmin(ctx, actor); err != nil {
		return err
	}
	if err := m.cfg.Store.SetRegistrationOpen(ctx, open); err != nil {
		return err
	}
	said := "off"
	if open {
		said = "on"
	}
	m.record(ctx, actor, "registration.changed", "", said)
	return nil
}

// Change sets the role, the status or both; an empty one stays as it is.
// Setting Active on a waiting account is how an admin accepts it.
func (m *Manager) Change(ctx context.Context, actor, id string, role Role, status Status) (Account, error) {
	if role == "" && status == "" || role != "" && role != User && role != Admin || status != "" && status != Active && status != Off {
		return Account{}, ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	a, err := m.target(ctx, actor, id)
	if err != nil {
		return Account{}, err
	}
	if role != "" && role != a.Role {
		if a.SSO {
			return Account{}, ErrSSORole
		}
		if err := m.cfg.Store.SetRole(ctx, id, role); err != nil {
			return Account{}, err
		}
		a.Role = role
		m.record(ctx, actor, "account.role", id, string(role))
	}
	if status != "" && status != a.Status {
		if err := m.cfg.Store.SetStatus(ctx, id, status); err != nil {
			return Account{}, err
		}
		was := a.Status
		a.Status = status
		switch {
		case status == Off:
			m.record(ctx, actor, "account.off", id, "")
			return a, m.endSessions(ctx, id)
		case was == Waiting:
			m.record(ctx, actor, "account.accepted", id, "")
		default:
			m.record(ctx, actor, "account.on", id, "")
		}
	}
	return a, nil
}

// Delete removes an account; for a waiting one that is how an admin refuses it.
func (m *Manager) Delete(ctx context.Context, actor, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := m.target(ctx, actor, id); err != nil {
		return err
	}
	if err := m.cfg.Store.Delete(ctx, id); err != nil {
		return err
	}
	m.record(ctx, actor, "account.deleted", id, "")
	return m.endSessions(ctx, id)
}

// target is the account to change. Nobody changes their own, and the one who
// asks must still be an admin, so an active admin always remains.
func (m *Manager) target(ctx context.Context, actor, id string) (Account, error) {
	if err := m.stillAdmin(ctx, actor); err != nil {
		return Account{}, err
	}
	if id == actor {
		return Account{}, ErrSelf
	}
	return m.cfg.Store.Get(ctx, id)
}

// stillAdmin re-reads who asks. The app's own guard already let them in; one
// that isn't in the store, such as an admin from the environment, is its word.
func (m *Manager) stillAdmin(ctx context.Context, actor string) error {
	a, err := m.cfg.Store.Get(ctx, actor)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil
	case err != nil:
		return err
	case a.Role != Admin || a.Status != Active:
		return ErrNotAdmin
	}
	return nil
}

func (m *Manager) endSessions(ctx context.Context, id string) error {
	if m.cfg.EndSessions == nil {
		return nil
	}
	return m.cfg.EndSessions(ctx, id)
}

func (m *Manager) record(ctx context.Context, actor, what, id, value string) {
	e := audit.Event{Type: what, UserID: actor}
	if id != "" {
		e.Target = "account:" + id
	}
	if value != "" {
		e.Detail = map[string]string{"value": value}
	}
	audit.Activity(ctx, m.cfg.Audit, e)
}
