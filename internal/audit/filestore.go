// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

// OpenFileStore opens, creating if absent, the two files with mode 0600. On
// Unix, an existing file is accepted only if it is a regular file with no
// group or world permissions, owned by the current user (or root), with a
// single link; it is opened without following symlinks (O_NOFOLLOW) and
// checked on the opened handle. Both files are locked, so one process (one
// store) owns a file set: a second store over either file fails with
// ErrLocked. On other platforms the store only checks for a regular file,
// takes no lock and does not sync the directory, so the operator must ensure
// a single writer.
func OpenFileStore(eventsPath, checkpointsPath string) (*FileStore, error) {
	if eventsPath == "" || checkpointsPath == "" || eventsPath == checkpointsPath {
		return nil, errors.New("audit: need two distinct file paths")
	}
	s := &FileStore{eventsPath: eventsPath, cpPath: checkpointsPath}
	var err error
	if s.events, err = openStoreFile(eventsPath); err != nil {
		return nil, err
	}
	if s.cps, err = openStoreFile(checkpointsPath); err != nil {
		_ = s.events.Close()
		return nil, err
	}
	return s, nil
}

// openStoreFile opens path read-write for append, creating it private, then
// checks the handle, locks it and refuses a file that ends mid-record.
func openStoreFile(path string) (*os.File, error) {
	const flags = os.O_RDWR | os.O_APPEND | openFlags
	created := true
	f, err := os.OpenFile(path, flags|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- caller-supplied ledger path
	if errors.Is(err, os.ErrExist) {
		created = false
		f, err = os.OpenFile(path, flags, 0) // #nosec G304 -- caller-supplied ledger path
	}
	if err != nil {
		return nil, fmt.Errorf("audit: opening %s: %w", path, err)
	}
	fail := func(err error) (*os.File, error) {
		_ = f.Close()
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		return fail(fmt.Errorf("audit: stat %s: %w", path, err))
	}
	if err := checkStoreFile(fi, path); err != nil {
		return fail(err)
	}
	if err := lockFile(f); err != nil {
		return fail(fmt.Errorf("audit: locking %s: %w", path, err))
	}
	if created {
		if err := syncDir(filepath.Dir(path)); err != nil {
			return fail(fmt.Errorf("audit: syncing directory of %s: %w", path, err))
		}
	}
	if err := checkTerminated(f, fi.Size(), path); err != nil {
		return fail(err)
	}
	return f, nil
}

// checkTerminated returns ErrTruncated if the file is non-empty and does not
// end in a newline.
func checkTerminated(f *os.File, size int64, path string) error {
	if size == 0 {
		return nil
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], size-1); err != nil {
		return fmt.Errorf("audit: reading %s: %w", path, err)
	}
	if last[0] != '\n' {
		return fmt.Errorf("%w: %s does not end in a newline", ErrTruncated, path)
	}
	return nil
}

// openChecked opens an existing ledger file for reading or repair, without
// following symlinks, and checks the handle.
func openChecked(path string, flag int) (*os.File, error) {
	f, err := os.OpenFile(path, flag|openFlags, 0) // #nosec G304 -- caller-supplied ledger path
	if err != nil {
		return nil, fmt.Errorf("audit: opening %s: %w", path, err)
	}
	fi, err := f.Stat()
	if err == nil {
		err = checkStoreFile(fi, path)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// RepairTruncatedTail removes an incomplete final line, left by a crash in
// the middle of an append, and returns the number of bytes removed. The
// record was never acknowledged to its caller, so nothing committed is lost.
// It is a deliberate operator action: call it only while no process has the
// store open, then reopen and let the ledger verify the chain. Complete
// records are never touched, and a suffix longer than one record is refused
// with ErrCorrupt instead of cut. It reads the file backward in fixed-size blocks,
// so its memory use does not grow with the size of the ledger.
func RepairTruncatedTail(path string) (int64, error) {
	f, err := openChecked(path, os.O_RDWR)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	if err := lockFile(f); err != nil {
		return 0, fmt.Errorf("audit: locking %s: %w", path, err)
	}
	return repairTail(f, path)
}

// repairBlock is the size of the one buffer RepairTruncatedTail reads with, so
// its memory use does not depend on the size of the ledger.
const repairBlock = 64 << 10

// repairTail truncates f after its last newline. It reads backward in blocks
// of repairBlock bytes, with int64 offsets, so only the incomplete suffix (and
// at most one block more) is read and nothing is held in memory but one block.
func repairTail(f *os.File, path string) (int64, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, fmt.Errorf("audit: reading %s: %w", path, err)
	}
	size := fi.Size()
	if size == 0 {
		return 0, nil
	}
	buf := make([]byte, repairBlock)
	keep := int64(0) // the file is cut here: just after the last newline, or 0
	for end := size; end > 0; {
		start := max(end-repairBlock, 0)
		block := buf[:end-start]
		if _, err := f.ReadAt(block, start); err != nil {
			return 0, fmt.Errorf("audit: reading %s: %w", path, err)
		}
		if i := bytes.LastIndexByte(block, '\n'); i >= 0 {
			keep = start + int64(i) + 1
			break
		}
		if size-start > maxRecordBytes {
			break // already longer than any record; refused below
		}
		end = start
	}
	if keep == size {
		return 0, nil // the last line is complete
	}
	// A crash in the middle of an append leaves less than one record. A longer
	// unterminated suffix is more likely the wrong file or damage, so nothing
	// is cut and the operator has to look.
	if size-keep > maxRecordBytes {
		return 0, fmt.Errorf("%w: %s ends with more than %d bytes without a newline, longer than any record; nothing was removed",
			ErrCorrupt, path, maxRecordBytes)
	}
	if err := f.Truncate(keep); err != nil {
		return 0, fmt.Errorf("audit: truncating %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		return 0, fmt.Errorf("audit: syncing %s: %w", path, err)
	}
	return size - keep, nil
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
	f, err := openChecked(path, os.O_RDONLY)
	if err != nil {
		return err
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
