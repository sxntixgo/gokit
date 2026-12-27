package accountstest

import (
	"cmp"
	"context"
	"slices"
	"sync"

	"github.com/sxntixgo/gokit/accounts"
	"github.com/sxntixgo/gokit/setup"
)

// Memory is an accounts.LocalStore in memory, for tests. Its zero value is empty.
type Memory struct {
	mu       sync.Mutex
	rows     []row
	subjects map[string]string // subject → account id
	closed   bool
	// Fail, when set, is what every call returns.
	Fail error
}

type row struct {
	accounts.Account
	hash string
}

var _ accounts.LocalStore = (*Memory)(nil)

// List implements accounts.Store.
func (m *Memory) List(context.Context) ([]accounts.Account, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var list []accounts.Account
	for _, r := range m.rows {
		list = append(list, r.Account)
	}
	slices.SortStableFunc(list, func(a, b accounts.Account) int {
		return cmp.Or(a.Created.Compare(b.Created), cmp.Compare(a.ID, b.ID))
	})
	return list, m.Fail
}

// find runs do on the row that is wanted; do says whether to keep it.
func (m *Memory) find(wanted func(row) bool, do func(*row) bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail != nil {
		return m.Fail
	}
	i := slices.IndexFunc(m.rows, wanted)
	if i < 0 {
		return accounts.ErrNotFound
	}
	if !do(&m.rows[i]) {
		m.rows = slices.Delete(m.rows, i, i+1)
	}
	return nil
}

func byID(id string) func(row) bool { return func(r row) bool { return r.ID == id } }

// Get implements accounts.Store.
func (m *Memory) Get(_ context.Context, id string) (a accounts.Account, err error) {
	err = m.find(byID(id), func(r *row) bool { a = r.Account; return true })
	return a, err
}

// ByLogin implements accounts.LocalStore.
func (m *Memory) ByLogin(_ context.Context, login string) (a accounts.Account, hash string, err error) {
	err = m.find(func(r row) bool { return r.Login == login }, func(r *row) bool { a, hash = r.Account, r.hash; return true })
	return a, hash, err
}

// SetRole implements accounts.Store.
func (m *Memory) SetRole(_ context.Context, id string, role accounts.Role) error {
	return m.find(byID(id), func(r *row) bool { r.Role = role; return true })
}

// SetStatus implements accounts.Store.
func (m *Memory) SetStatus(_ context.Context, id string, status accounts.Status) error {
	return m.find(byID(id), func(r *row) bool { r.Status = status; return true })
}

// Delete implements accounts.Store.
func (m *Memory) Delete(_ context.Context, id string) error {
	return m.find(byID(id), func(*row) bool {
		for s, owner := range m.subjects {
			if owner == id {
				delete(m.subjects, s)
			}
		}
		return false
	})
}

// BySubject implements accounts.LocalStore.
func (m *Memory) BySubject(_ context.Context, subject string) (a accounts.Account, err error) {
	m.mu.Lock()
	id, ok := m.subjects[subject]
	m.mu.Unlock()
	if !ok && m.Fail == nil {
		return a, accounts.ErrNotFound
	}
	err = m.find(byID(id), func(r *row) bool { a = r.Account; return true })
	return a, err
}

// ByEmail implements accounts.LocalStore.
func (m *Memory) ByEmail(_ context.Context, email string) (a accounts.Account, err error) {
	err = m.find(func(r row) bool { return email != "" && r.Email == email }, func(r *row) bool { a = r.Account; return true })
	return a, err
}

// Link implements accounts.LocalStore.
func (m *Memory) Link(_ context.Context, subject, id, email string) error {
	return m.find(byID(id), func(r *row) bool {
		if m.subjects == nil {
			m.subjects = map[string]string{}
		}
		m.subjects[subject] = id
		if email != "" {
			for i := range m.rows {
				if m.rows[i].Email == email {
					m.rows[i].Email = ""
				}
			}
			r.Email = email
		}
		return true
	})
}

// Create implements accounts.LocalStore.
func (m *Memory) Create(_ context.Context, a accounts.Account, hash string) error {
	return m.add(a, hash, false)
}

// CreateFirstAdmin implements accounts.LocalStore.
func (m *Memory) CreateFirstAdmin(_ context.Context, a accounts.Account, hash string) error {
	return m.add(a, hash, true)
}

func (m *Memory) add(a accounts.Account, hash string, first bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail != nil {
		return m.Fail
	}
	for _, r := range m.rows {
		if first && r.Role == accounts.Admin && r.Status == accounts.Active && r.hash != "" {
			return setup.ErrDone
		}
	}
	for _, r := range m.rows {
		if r.ID == a.ID || r.Login == a.Login {
			return accounts.ErrTaken
		}
	}
	m.rows = append(m.rows, row{a, hash})
	return nil
}

// RegistrationOpen implements accounts.Store.
func (m *Memory) RegistrationOpen(context.Context) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.closed, m.Fail
}

// SetRegistrationOpen implements accounts.Store.
func (m *Memory) SetRegistrationOpen(_ context.Context, open bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = !open
	return m.Fail
}
