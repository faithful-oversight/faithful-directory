// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// N7: the file store opens only private, regular, single-link files without
// following symlinks, and one store owns a file set.
func TestN7FileStoreRefusesUnsafeFiles(t *testing.T) {
	t.Parallel()
	mk := func(t *testing.T) (dir, ev, cp string) {
		t.Helper()
		dir = t.TempDir()
		return dir, filepath.Join(dir, "e.jsonl"), filepath.Join(dir, "c.jsonl")
	}
	write := func(t *testing.T, path string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, nil, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, mode := range []os.FileMode{0o666, 0o644, 0o640, 0o620, 0o604} {
		_, ev, cp := mk(t)
		write(t, ev, mode)
		if _, err := OpenFileStore(ev, cp); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("events file with mode %04o accepted: %v", mode, err)
		}
		_, ev, cp = mk(t)
		write(t, cp, mode)
		if _, err := OpenFileStore(ev, cp); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("checkpoints file with mode %04o accepted: %v", mode, err)
		}
	}
	// A refused open leaves nothing locked behind.
	_, ev, cp := mk(t)
	write(t, cp, 0o666)
	if _, err := OpenFileStore(ev, cp); err == nil {
		t.Fatal("setup: unsafe checkpoints accepted")
	}
	if err := os.Chmod(cp, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := OpenFileStore(ev, cp)
	if err != nil {
		t.Fatalf("after fixing the mode: %v", err)
	}
	_ = st.Close()

	// Symlinks, to a file or to nothing, are not followed.
	dir, ev, cp := mk(t)
	target := filepath.Join(dir, "elsewhere")
	write(t, target, 0o600)
	if err := os.Symlink(target, cp); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileStore(ev, cp); err == nil {
		t.Error("a symlinked checkpoints file was followed")
	}
	_ = os.Remove(cp)
	_ = os.Remove(ev)
	if err := os.Symlink(filepath.Join(dir, "does-not-exist"), ev); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileStore(ev, cp); err == nil {
		t.Error("a dangling symlink was created through")
	}
	if _, err := os.Lstat(filepath.Join(dir, "does-not-exist")); err == nil {
		t.Error("the dangling symlink's target was created")
	}

	// A hard link means someone else can write the same inode.
	dir, ev, cp = mk(t)
	write(t, ev, 0o600)
	if err := os.Link(ev, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileStore(ev, cp); err == nil || !strings.Contains(err.Error(), "hard links") {
		t.Errorf("a hard-linked file was accepted: %v", err)
	}

	// Not a regular file: a FIFO must be refused without blocking.
	_, ev, cp = mk(t)
	if err := syscall.Mkfifo(ev, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := OpenFileStore(ev, cp); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO was accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("opening a FIFO blocked")
	}
	// A directory too.
	_, ev, cp = mk(t)
	if err := os.Mkdir(cp, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileStore(ev, cp); err == nil {
		t.Error("a directory was accepted")
	}

	// RepairTruncatedTail and reads apply the same checks.
	_, ev, _ = mk(t)
	write(t, ev, 0o666)
	if _, err := RepairTruncatedTail(ev); err == nil {
		t.Error("repair accepted a world-writable file")
	}
}

func TestN7OneStorePerFileSet(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ev, cp := filepath.Join(dir, "e.jsonl"), filepath.Join(dir, "c.jsonl")
	first, err := OpenFileStore(ev, cp)
	if err != nil {
		t.Fatal(err)
	}
	// Created private.
	for _, p := range []string{ev, cp} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", p, fi, err)
		}
	}
	// A second store with the same events file, the same checkpoints file, or a mix: locked out.
	for name, paths := range map[string][2]string{
		"same events":      {ev, filepath.Join(dir, "other-c.jsonl")},
		"same checkpoints": {filepath.Join(dir, "other-e.jsonl"), cp},
		"same both":        {ev, cp},
	} {
		if s, err := OpenFileStore(paths[0], paths[1]); !errors.Is(err, ErrLocked) {
			if s != nil {
				_ = s.Close()
			}
			t.Errorf("%s: %v", name, err)
		}
	}
	// The refused attempts did not leave the other file locked: after Close both open again.
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := OpenFileStore(ev, cp)
	if err != nil {
		t.Fatalf("after Close: %v", err)
	}
	_ = again.Close()
	if s, err := OpenFileStore(filepath.Join(dir, "other-e.jsonl"), filepath.Join(dir, "other-c.jsonl")); err != nil {
		t.Fatalf("a second, unrelated file set: %v", err)
	} else {
		_ = s.Close()
	}
}
