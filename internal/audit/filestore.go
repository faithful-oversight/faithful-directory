// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

// FileStore is an append-only JSON Lines Store: one file of events and one
// of checkpoints. Each record is written with a single write followed by
// fsync, and ends with a newline. The store never rewrites or truncates a
// file it has opened. It holds an exclusive advisory lock on the events file
// (where the platform supports it) so two writers cannot interleave.
//
// A crash can leave a partial last line. OpenFileStore refuses such a file
// with ErrTruncated; see RepairTruncatedTail for the explicit recovery step.
type FileStore struct {
	mu         sync.Mutex
	eventsPath string
	cpPath     string
	events     *os.File
	cps        *os.File
	broken     error
	closed     bool
}

// OpenFileStore opens, creating if absent, the two files with mode 0600.
func OpenFileStore(eventsPath, checkpointsPath string) (*FileStore, error) {
	if eventsPath == "" || checkpointsPath == "" || eventsPath == checkpointsPath {
		return nil, errors.New("audit: need two distinct file paths")
	}
	for _, p := range []string{eventsPath, checkpointsPath} {
		if err := checkTerminated(p); err != nil {
			return nil, err
		}
	}
	s := &FileStore{eventsPath: eventsPath, cpPath: checkpointsPath}
	var err error
	if s.events, err = openAppend(eventsPath); err != nil {
		return nil, err
	}
	if err := lockFile(s.events); err != nil {
		_ = s.events.Close()
		return nil, fmt.Errorf("audit: locking %s: %w", eventsPath, err)
	}
	if s.cps, err = openAppend(checkpointsPath); err != nil {
		_ = s.events.Close()
		return nil, err
	}
	return s, nil
}

func openAppend(path string) (*os.File, error) {
	_, statErr := os.Stat(path)
	created := errors.Is(statErr, os.ErrNotExist)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- caller-supplied ledger path
	if err != nil {
		return nil, fmt.Errorf("audit: opening %s: %w", path, err)
	}
	if created {
		if err := syncDir(filepath.Dir(path)); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("audit: syncing directory of %s: %w", path, err)
		}
	}
	return f, nil
}

// checkTerminated returns ErrTruncated if the file is non-empty and does not
// end in a newline.
func checkTerminated(path string) error {
	f, err := os.Open(path) // #nosec G304 -- caller-supplied ledger path
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("audit: opening %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return fmt.Errorf("audit: stat %s: %w", path, err)
	}
	if st.Size() == 0 {
		return nil
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], st.Size()-1); err != nil {
		return fmt.Errorf("audit: reading %s: %w", path, err)
	}
	if last[0] != '\n' {
		return fmt.Errorf("%w: %s does not end in a newline", ErrTruncated, path)
	}
	return nil
}

// RepairTruncatedTail removes an incomplete final line, left by a crash in
// the middle of an append, and returns the number of bytes removed. The
// record was never acknowledged to its caller, so nothing committed is lost.
// It is a deliberate operator action: call it only while no process has the
// store open, then reopen and let the ledger verify the chain. Complete
// records are never touched.
func RepairTruncatedTail(path string) (int64, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- caller-supplied ledger path
	if err != nil {
		return 0, fmt.Errorf("audit: opening %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	if err := lockFile(f); err != nil {
		return 0, fmt.Errorf("audit: locking %s: %w", path, err)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return 0, fmt.Errorf("audit: reading %s: %w", path, err)
	}
	if len(data) == 0 || data[len(data)-1] == '\n' {
		return 0, nil
	}
	keep := 0
	for i := range slices.Backward(data) {
		if data[i] == '\n' {
			keep = i + 1
			break
		}
	}
	if err := f.Truncate(int64(keep)); err != nil {
		return 0, fmt.Errorf("audit: truncating %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		return 0, fmt.Errorf("audit: syncing %s: %w", path, err)
	}
	return int64(len(data) - keep), nil
}

func (s *FileStore) appendRecord(ctx context.Context, f *os.File, rec any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := marshalRecord(rec)
	if err != nil {
		return fmt.Errorf("audit: encoding record: %w", err)
	}
	raw = append(raw, '\n')
	if len(raw) > maxRecordBytes {
		return fmt.Errorf("%w: %d bytes, the limit is %d", ErrRecordTooLarge, len(raw), maxRecordBytes)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if s.broken != nil {
		return fmt.Errorf("%w: %w", ErrLedgerFailed, s.broken)
	}
	n, err := f.Write(raw)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		// The file may now end in a partial line. Refuse everything further;
		// recovery is an explicit, logged operator step.
		s.broken = err
		return fmt.Errorf("audit: writing %s: %w", f.Name(), err)
	}
	return nil
}

// AppendEvent implements Store.
func (s *FileStore) AppendEvent(ctx context.Context, e Event) error {
	return s.appendRecord(ctx, s.events, e)
}

// AppendCheckpoint implements Store.
func (s *FileStore) AppendCheckpoint(ctx context.Context, c Checkpoint) error {
	return s.appendRecord(ctx, s.cps, c)
}

// ReadEvents implements Store.
func (s *FileStore) ReadEvents(ctx context.Context, fn func(Event) error) error {
	s.mu.Lock() // block appends while reading so no partial line is observed
	defer s.mu.Unlock()
	return s.readLocked(ctx, s.eventsPath, func(raw []byte) error {
		e, err := ParseEvent(raw)
		if err != nil {
			return err
		}
		return fn(e)
	})
}

// ReadCheckpoints implements Store.
func (s *FileStore) ReadCheckpoints(ctx context.Context, fn func(Checkpoint) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readLocked(ctx, s.cpPath, func(raw []byte) error {
		c, err := ParseCheckpoint(raw)
		if err != nil {
			return err
		}
		return fn(c)
	})
}

func (s *FileStore) readLocked(ctx context.Context, path string, fn func(raw []byte) error) error {
	if s.closed {
		return ErrClosed
	}
	f, err := os.Open(path) // #nosec G304 -- path chosen at OpenFileStore
	if err != nil {
		return fmt.Errorf("audit: opening %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	return scanJSONL(f, func(_ int, raw []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return fn(raw)
	})
}

// Close implements Store. It releases the file lock.
func (s *FileStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return errors.Join(s.events.Close(), s.cps.Close())
}
