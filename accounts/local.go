package accounts

import (
	"context"
	"crypto/rand"
	"errors"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/sxntixgo/gokit/setup"
)

// Limits on what people type.
const (
	MinPassword = 10
	maxPassword = 1024

	maxTries  = 10 // wrong passwords, or registrations, from one address…
	triesLast = 15 * time.Minute
)

// Errors of Local whose text is safe to show to the person who asked.
var (
	ErrWrong    = errors.New("the user name or the password is not right")
	ErrTooMany  = errors.New("too many tries: wait 15 minutes, then try again")
	ErrTaken    = errors.New("somebody already uses this user name")
	ErrLogin    = errors.New("a user name has 2 to 64 letters, digits, dots, dashes, underscores or @")
	ErrPassword = errors.New("a password has at least 10 characters")
)

var loginShape = regexp.MustCompile(`^[a-z0-9][a-z0-9._@+-]{1,63}$`)

// LocalStore is a Store that keeps passwords too; sqlaccounts has one.
type LocalStore interface {
	Store
	// ByLogin finds an account by its lower-case login, with its password hash
	// ("" for one that has no password), or returns ErrNotFound.
	ByLogin(ctx context.Context, login string) (Account, string, error)
	// Create adds an account, or returns ErrTaken when its login or id is in use.
	Create(ctx context.Context, a Account, hash string) error
	// CreateFirstAdmin is Create, in one transaction that first checks that there
	// is no active admin with a password; it returns setup.ErrDone when there is.
	CreateFirstAdmin(ctx context.Context, a Account, hash string) error
	// BySubject finds the account an identity provider's subject is linked to, or
	// returns ErrNotFound.
	BySubject(ctx context.Context, subject string) (Account, error)
	// ByEmail finds the account whose verified e-mail this is (lower-case), or
	// returns ErrNotFound.
	ByEmail(ctx context.Context, email string) (Account, error)
	// Link ties subject to account id (moving it from any other account) and,
	// unless email is "", records it as that account's verified e-mail (taking it
	// from any other). ErrNotFound when there is no such account.
	Link(ctx context.Context, subject, id, email string) error
}

// SSOUser is who the identity provider says signed in.
type SSOUser struct {
	Subject string // the provider's id for them: "sub"
	Email   string // only an address the provider verified (oidc.VerifiedEmail), else ""
	Login   string // the user name to give a new account; the subject when ""
	Name    string
}

// Local signs people in with a user name and a password, for apps that kept no
// passwords before. Start the session yourself when a call succeeds.
type Local struct {
	m     *Manager
	store LocalStore
	now   func() time.Time

	mu    sync.Mutex
	tries map[string][]time.Time
	work  chan struct{} // hashing is slow on purpose: a few at a time

	gate   atomic.Pointer[setup.Gate] // the first setup, see StartGate
	nobody func() string              // a hash to compare with when there is no account
}

// NewLocal returns a Local over the Manager's own Store, which must be a LocalStore.
func NewLocal(m *Manager) *Local {
	store, ok := m.cfg.Store.(LocalStore)
	if !ok {
		panic("accounts: NewLocal needs a Manager whose Store is a LocalStore")
	}
	return &Local{m: m, store: store, now: time.Now, tries: map[string][]time.Time{}, work: make(chan struct{}, 2),
		nobody: sync.OnceValue(func() string { h, _ := HashPassword(rand.Text()); return h })}
}

// SignIn checks a password. ip is who asks, for the limit on wrong tries. A
// wrong user name costs as long as a wrong password and gives the same answer.
func (l *Local) SignIn(ctx context.Context, login, password, ip string) (Account, error) {
	if !l.allow("in:" + ip) {
		return Account{}, ErrTooMany
	}
	a, hash, err := l.store.ByLogin(ctx, clean(login))
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Account{}, err
	}
	known := err == nil && hash != ""
	if !known {
		hash = l.nobody()
	}
	if len(password) > maxPassword || !l.check(hash, password) || !known {
		return Account{}, ErrWrong
	}
	l.forget("in:" + ip)
	if err := MaySignIn(a.Status); err != nil {
		return Account{}, err
	}
	return a, nil
}

// Register adds a user who waits until an admin accepts them.
func (l *Local) Register(ctx context.Context, login, password, ip string) (Account, error) {
	if err := l.m.CanRegister(ctx); err != nil {
		return Account{}, err
	}
	a, err := newAccount(login, password, User, Waiting, l.now())
	if err != nil {
		return Account{}, err
	}
	if !l.allow("new:" + ip) {
		return Account{}, ErrTooMany
	}
	hash, err := l.hash(password)
	if err != nil {
		return Account{}, err
	}
	return a, l.store.Create(ctx, a, hash)
}

// Setup is the Config of a setup.Gate for this app: it asks for the first admin
// while there is no SSO and no admin with a password.
func (l *Local) Setup() setup.Config {
	return setup.Config{
		Needed: func(ctx context.Context) (bool, error) {
			if l.m.cfg.SSO() {
				return false, nil
			}
			list, err := l.store.List(ctx)
			if err != nil {
				return false, err
			}
			for _, a := range list {
				if a.Role == Admin && a.Status == Active && !a.SSO {
					return false, nil
				}
			}
			return true, nil
		},
		Create: func(ctx context.Context, in setup.Input) (string, error) {
			a, err := newAccount(in.Login, in.Password, Admin, Active, l.now())
			if err != nil {
				return "", &setup.InputError{Reason: err.Error()}
			}
			hash, err := l.hash(in.Password)
			if err != nil {
				return "", err
			}
			err = l.store.CreateFirstAdmin(ctx, a, hash)
			if errors.Is(err, ErrTaken) {
				return "", &setup.InputError{Reason: err.Error()}
			}
			return a.ID, err
		},
	}
}

// FromSSO is the account of somebody the identity provider let in, as role, and
// updated to that role at every sign-in. It is, in this order: the account the
// subject is linked to; the one whose id is the subject (accounts made before
// links were kept); the one with u.Email, which the subject is linked to from now
// on, so a new provider (or the person made again there) finds the same account,
// as long as it gives the same verified e-mail; or a new one, with the subject as
// its id. A user name never matches. The verified e-mail is recorded at every
// sign-in. It returns ErrOff when an admin turned the account off. A registration
// that still waits under the same login gives way to a new account: nobody ever
// used it, and its password must not open the new account.
func (l *Local) FromSSO(ctx context.Context, u SSOUser, role Role) (Account, error) {
	if role != Admin {
		role = User
	}
	email := clean(u.Email)
	l.m.mu.Lock()
	defer l.m.mu.Unlock()
	a, err := l.ssoAccount(ctx, u.Subject, email)
	if err == nil {
		if (email != "" && a.Email != email) || !a.linked {
			if err := l.store.Link(ctx, u.Subject, a.ID, email); err != nil {
				return Account{}, err
			}
			if email != "" {
				a.Email = email
			}
		}
		if a.Role != role {
			if err := l.store.SetRole(ctx, a.ID, role); err != nil {
				return Account{}, err
			}
			a.Role = role
		}
		return a.Account, MaySignIn(a.Status)
	}
	if !errors.Is(err, ErrNotFound) {
		return Account{}, err
	}
	n := Account{ID: u.Subject, Login: clean(u.Login), Email: email, Name: u.Name, Role: role, Status: Active, SSO: true, Created: l.now().UTC().Truncate(time.Second)}
	if n.Login == "" {
		n.Login = clean(u.Subject)
	}
	if err := l.createSSO(ctx, &n); err != nil {
		return Account{}, err
	}
	return n, l.store.Link(ctx, u.Subject, n.ID, email)
}

// found is an account FromSSO found, and whether its subject is linked to it already.
type found struct {
	Account
	linked bool
}

func (l *Local) ssoAccount(ctx context.Context, subject, email string) (found, error) {
	if a, err := l.store.BySubject(ctx, subject); !errors.Is(err, ErrNotFound) {
		return found{a, true}, err
	}
	if a, err := l.store.Get(ctx, subject); !errors.Is(err, ErrNotFound) {
		return found{a, false}, err
	}
	if email == "" {
		return found{}, ErrNotFound
	}
	a, err := l.store.ByEmail(ctx, email)
	if err == nil && a.Status == Waiting { // nobody accepted it: it can't be somebody's account yet
		return found{}, ErrNotFound
	}
	return found{a, false}, err
}

// createSSO makes a, under its subject as login when a password account has its name.
func (l *Local) createSSO(ctx context.Context, a *Account) error {
	switch old, _, err := l.store.ByLogin(ctx, a.Login); {
	case errors.Is(err, ErrNotFound):
	case err != nil:
		return err
	case old.Status == Waiting:
		if err := l.store.Delete(ctx, old.ID); err != nil {
			return err
		}
	default: // a password account has that name; the provider's subject never clashes
		a.Login = clean(a.ID)
	}
	return l.store.Create(ctx, *a, "")
}

func newAccount(login, password string, role Role, status Status, now time.Time) (Account, error) {
	login = clean(login)
	if !loginShape.MatchString(login) {
		return Account{}, ErrLogin
	}
	if utf8.RuneCountInString(password) < MinPassword || len(password) > maxPassword {
		return Account{}, ErrPassword
	}
	return Account{ID: "local-" + strings.ToLower(rand.Text()), Login: login, Role: role, Status: status, Created: now.UTC().Truncate(time.Second)}, nil
}

func clean(login string) string { return strings.ToLower(strings.TrimSpace(login)) }

func (l *Local) hash(password string) (string, error) {
	l.work <- struct{}{}
	defer func() { <-l.work }()
	return HashPassword(password)
}

func (l *Local) check(hash, password string) bool {
	l.work <- struct{}{}
	defer func() { <-l.work }()
	return CheckPassword(hash, password)
}

// allow counts a try, unless this address already had too many lately.
func (l *Local) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	since := l.now().Add(-triesLast)
	for k, at := range l.tries {
		if at[len(at)-1].Before(since) {
			delete(l.tries, k)
		}
	}
	var kept []time.Time
	for _, at := range l.tries[key] {
		if !at.Before(since) {
			kept = append(kept, at)
		}
	}
	if len(kept) >= maxTries {
		l.tries[key] = kept
		return false
	}
	l.tries[key] = append(kept, l.now())
	return true
}

func (l *Local) forget(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.tries, key)
}
