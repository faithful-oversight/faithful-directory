// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"sort"
	"sync"
)

// Store persists flights so a run can be resumed. Implementations must copy
// on the way in and out, so callers never share memory with the store, and
// must make Save atomic with the revision check.
type Store interface {
	// Create stores a new flight; ErrExists if the ID is taken. It sets Rev to 1.
	Create(ctx context.Context, f *Flight) error
	// Load returns a copy of the flight; ErrNotFound if absent.
	Load(ctx context.Context, id string) (*Flight, error)
	// Save replaces the flight if f.Rev equals the stored Rev, then increments
	// f.Rev; ErrConflict otherwise, ErrNotFound if absent.
	Save(ctx context.Context, f *Flight) error
	// ListByStage returns copies of flights in any of the stages, ordered by ID.
	ListByStage(ctx context.Context, stages ...Stage) ([]*Flight, error)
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

// Save implements Store.
func (m *MemoryStore) Save(ctx context.Context, f *Flight) error {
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
		for _, s := range stages {
			if f.Stage == s {
				out = append(out, f.Clone())
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
