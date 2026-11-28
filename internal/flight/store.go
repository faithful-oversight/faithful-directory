// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"
)

// Store persists flights so a run can be resumed. Implementations must copy
// on the way in and out, so callers never share memory with the store, and
// must make Save atomic with the revision check and the precondition.
type Store interface {
	// Create stores a new flight; ErrExists if the ID is taken. It sets Rev to 1.
	Create(ctx context.Context, f *Flight) error
	// Load returns a copy of the flight; ErrNotFound if absent.
	Load(ctx context.Context, id string) (*Flight, error)
	// Save replaces the flight if f.Rev equals the stored Rev and pre accepts
	// the stored flight at the moment of the write, then increments f.Rev.
	// Both tests and the write are one atomic step: under the same lock or in
	// the same transaction, with the time read there (see Precondition). It
	// returns ErrNotFound if the flight is absent, ErrConflict if the revision
	// moved, and the error of Precondition.Check (wrapping ErrLeaseLost or
	// ErrNotEligible) if the precondition refused. Whatever it returns, a
	// refusal writes nothing.
	Save(ctx context.Context, f *Flight, pre Precondition) error
	// ListByStage returns copies of flights in any of the stages, ordered by ID.
	ListByStage(ctx context.Context, stages ...Stage) ([]*Flight, error)
}

// Precondition is what must still be true when a Store commits a Save,
// beyond the revision. The runner checks the same things itself before it
// calls Save, but time passes inside Save (waiting for a lock, a round trip, a
// write), so only the store's own commit point can decide. The zero value
// asks for nothing beyond the revision.
//
// A Store evaluates it with Check against the stored flight, at the time of
// the commit, under the same lock or in the same transaction as the revision
// compare-and-set. MemoryStore reads that time from Clock while it holds its
// write lock. A durable store must not run the check in the application and
// then write: it must make it part of the conditional write itself, for
// example
//
//	UPDATE flights SET ... WHERE id = $id AND rev = $rev
//	  AND ($token = '' OR (lease_token = $token AND lease_epoch = $epoch
//	                       AND lease_expires > :now))
//	  AND ($through IS NULL OR :now <= $through)
//
// where :now is the database's authoritative clock at the commit. If that
// clock can differ from the runners' clocks (which wrote LeaseExpires and the
// gate sample times), the store must evaluate with now advanced by its bound
// on that skew, so that skew can only refuse a write early, never let one
// through late. MemoryStore and the runner share one clock, so its margin is
// zero.
type Precondition struct {
	// Token and Epoch name the claim the write is made under. When Token is
	// set, the stored flight must carry exactly this lease token and epoch,
	// and the stored lease must still be unexpired at the commit.
	Token string
	Epoch int64
	// Through, when set, is the last instant at which the write may commit
	// (inclusive), for example the moment the oldest gate sample of a terminal
	// promotion goes stale.
	Through time.Time
	// Clock is the time source for a store that has no authoritative clock of
	// its own (MemoryStore). It is read at the commit point. Nil means the
	// wall clock.
	Clock Clock
}

// Empty reports whether p asks for nothing beyond the revision.
func (p Precondition) Empty() bool { return p.Token == "" && p.Through.IsZero() }

// Check evaluates p against the stored flight at now, the time of the commit.
// The refusal wraps ErrLeaseLost (the claim is not the stored one, or it has
// expired) or ErrNotEligible (the commit is past Through).
func (p Precondition) Check(stored *Flight, now time.Time) error {
	if p.Token != "" {
		if stored.LeaseToken != p.Token || stored.LeaseEpoch != p.Epoch {
			return fmt.Errorf("%w: at the commit the stored claim is another one", ErrLeaseLost)
		}
		if !now.Before(stored.LeaseExpires) {
			return fmt.Errorf("%w: the claim expired before the commit", ErrLeaseLost)
		}
	}
	if !p.Through.IsZero() && now.After(p.Through) {
		return fmt.Errorf("%w: the commit came after %s, the last instant it was valid", ErrNotEligible, p.Through.Format(time.RFC3339Nano))
	}
	return nil
}

func (p Precondition) now() time.Time {
	if p.Clock == nil {
		return RealClock{}.Now()
	}
	return p.Clock.Now()
}

// MemoryStore is an in-memory Store, safe for concurrent use.
type MemoryStore struct {
	mu      sync.Mutex
	flights map[string]*Flight
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore { return &MemoryStore{flights: map[string]*Flight{}} }

// Create implements Store.
func (m *MemoryStore) Create(ctx context.Context, f *Flight) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.flights[f.ID]; ok {
		return ErrExists
	}
	f.Rev = 1
	m.flights[f.ID] = f.Clone()
	return nil
}

// Load implements Store.
func (m *MemoryStore) Load(ctx context.Context, id string) (*Flight, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.flights[id]
	if !ok {
		return nil, ErrNotFound
	}
	return f.Clone(), nil
}

// Save implements Store. The revision and the precondition are checked, and
// the time for the precondition is read, while the write lock is held.
func (m *MemoryStore) Save(ctx context.Context, f *Flight, pre Precondition) error {
	return m.save(ctx, f, pre, nil)
}

// save is Save with an optional observer, called under the lock just before
// the write (after every check passed), which tests use to judge the write as
// of the commit. now is the instant the precondition was judged at (zero when
// the precondition was empty and no time was read).
func (m *MemoryStore) save(ctx context.Context, f *Flight, pre Precondition, onCommit func(stored, next *Flight, now time.Time)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.flights[f.ID]
	if !ok {
		return ErrNotFound
	}
	if cur.Rev != f.Rev {
		return ErrConflict
	}
	var now time.Time
	if !pre.Empty() {
		now = pre.now()
		if err := pre.Check(cur, now); err != nil {
			return err
		}
	}
	if onCommit != nil {
		onCommit(cur.Clone(), f.Clone(), now)
	}
	f.Rev++
	m.flights[f.ID] = f.Clone()
	return nil
}

// ListByStage implements Store.
func (m *MemoryStore) ListByStage(ctx context.Context, stages ...Stage) ([]*Flight, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*Flight
	for _, f := range m.flights {
		if slices.Contains(stages, f.Stage) {
			out = append(out, f.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
