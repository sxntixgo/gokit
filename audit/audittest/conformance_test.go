package audittest_test

import (
	"context"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/sxntixgo/gokit/audit"
	"github.com/sxntixgo/gokit/audit/audittest"
)

// The suite runs in-repo against this in-memory Store — the same role
// sessiontest's suite plays against a fake: it proves the assertions are
// satisfiable and shows implementers exactly what conformance means. Apps run
// Conformance against their real database instead.
func TestConformanceMemStore(t *testing.T) {
	audittest.Conformance(t, func() audittest.Store { return newMemStore() })
}

// -- a tiny in-memory Store ---------------------------------------------------

type memStore struct {
	mu     sync.Mutex
	events []audit.Event // append order; reads sort by time themselves
}

func newMemStore() *memStore { return &memStore{} }

func (m *memStore) Record(ctx context.Context, e audit.Event) error {
	// Snapshot like a database would: later mutation of the caller's map
	// must not rewrite history.
	copied := e
	if e.Detail != nil {
		copied.Detail = make(map[string]string, len(e.Detail))
		for k, v := range e.Detail {
			copied.Detail[k] = v
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, copied)
	return nil
}

// rows returns a filtered, newest-first view; stable sort keeps equal-time
// events in arrival order.
func (m *memStore) rows(filter func(audit.Event) bool, limit int) []audit.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []audit.Event
	for _, e := range m.events {
		if filter(e) {
			e.Detail = copyDetail(e.Detail)
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (m *memStore) ListUser(ctx context.Context, userID string, types []string, limit int) ([]audit.Event, error) {
	want := func(e audit.Event) bool { return e.UserID == userID }
	if len(types) > 0 {
		prev := want
		want = func(e audit.Event) bool {
			return prev(e) && contains(types, e.Type)
		}
	}
	return m.rows(want, limit), nil
}

func (m *memStore) List(ctx context.Context, f audit.Filter) ([]audit.Event, error) {
	out := m.rows(func(e audit.Event) bool {
		return (f.UserID == "" || e.UserID == f.UserID) &&
			(len(f.Types) == 0 || contains(f.Types, e.Type)) &&
			(f.Since.IsZero() || !e.Time.Before(f.Since)) &&
			(f.Until.IsZero() || e.Time.Before(f.Until))
	}, 0)
	out = out[min(max(f.Offset, 0), len(out)):]
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (m *memStore) ListTarget(ctx context.Context, target string, limit int) ([]audit.Event, error) {
	return m.rows(func(e audit.Event) bool { return e.Target == target }, limit), nil
}

func (m *memStore) DeleteBefore(ctx context.Context, t time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.events[:0]
	var n int
	for _, e := range m.events {
		if e.Time.Before(t) { // strictly before, like DELETE WHERE time < ?
			n++
			continue
		}
		kept = append(kept, e)
	}
	m.events = kept
	return n, nil
}

func copyDetail(d map[string]string) map[string]string {
	if d == nil || len(d) == 0 {
		return d
	}
	out := make(map[string]string, len(d))
	for k, v := range d {
		out[k] = v
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
