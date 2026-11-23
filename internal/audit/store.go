// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
)

// Store persists ledger records, append-only. Implementations must not
// return nil from an Append method until the record is durable, must never
// modify or remove a stored record, and must return records in append order.
type Store interface {
	// AppendEvent durably appends one sealed event.
	AppendEvent(ctx context.Context, e Event) error
	// AppendCheckpoint durably appends one checkpoint.
	AppendCheckpoint(ctx context.Context, c Checkpoint) error
	// ReadEvents calls fn for each stored event in order; it stops at the first error.
	ReadEvents(ctx context.Context, fn func(Event) error) error
	// ReadCheckpoints calls fn for each stored checkpoint in order.
	ReadCheckpoints(ctx context.Context, fn func(Checkpoint) error) error
	// Close releases resources. The store is unusable afterwards.
	Close() error
}

// MemoryStore is an in-memory Store for tests and tools. Records are kept as
// JSON bytes, so later changes to a caller's event cannot alter what is stored.
type MemoryStore struct {
	mu     sync.Mutex
	events [][]byte
	cps    [][]byte
	closed bool
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

// AppendEvent implements Store.
func (m *MemoryStore) AppendEvent(ctx context.Context, e Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("audit: encoding event: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	m.events = append(m.events, raw)
	return nil
}

// AppendCheckpoint implements Store.
func (m *MemoryStore) AppendCheckpoint(ctx context.Context, c Checkpoint) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := marshalCheckpoint(c)
	if err != nil {
		return fmt.Errorf("audit: encoding checkpoint: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	m.cps = append(m.cps, raw)
	return nil
}

// ReadEvents implements Store.
func (m *MemoryStore) ReadEvents(ctx context.Context, fn func(Event) error) error {
	m.mu.Lock()
	snapshot := append([][]byte(nil), m.events...)
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return ErrClosed
	}
	for _, raw := range snapshot {
		if err := ctx.Err(); err != nil {
			return err
		}
		e, err := ParseEvent(raw)
		if err != nil {
			return err
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return nil
}

// ReadCheckpoints implements Store.
func (m *MemoryStore) ReadCheckpoints(ctx context.Context, fn func(Checkpoint) error) error {
	m.mu.Lock()
	snapshot := append([][]byte(nil), m.cps...)
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return ErrClosed
	}
	for _, raw := range snapshot {
		if err := ctx.Err(); err != nil {
			return err
		}
		c, err := ParseCheckpoint(raw)
		if err != nil {
			return err
		}
		if err := fn(c); err != nil {
			return err
		}
	}
	return nil
}

// Close implements Store.
func (m *MemoryStore) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}
