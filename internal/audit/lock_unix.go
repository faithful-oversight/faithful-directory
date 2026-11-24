// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package audit

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// openFlags are added to every open of a ledger file: never follow a symlink
// in the last path element, and never block opening a FIFO.
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// checkStoreFile refuses a ledger file that is not private to this service:
// anything but a regular file, any group or world permission bit, an owner
// other than the current user (or root), or a second hard link. The check is
// made on the opened handle, so the file cannot be swapped after it.
func checkStoreFile(fi os.FileInfo, path string) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("audit: %s is not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("audit: %s has mode %04o: group and world access must be off (chmod 600)", path, uint32(perm))
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if uid := uint32(os.Geteuid()); st.Uid != uid && st.Uid != 0 { // #nosec G115 -- uids are small non-negative numbers
			return fmt.Errorf("audit: %s is owned by uid %d, not by this service", path, st.Uid)
		}
		if st.Nlink > 1 {
			return fmt.Errorf("audit: %s has %d hard links", path, st.Nlink)
		}
	}
	return nil
}

// lockFile takes an exclusive, non-blocking advisory lock on f.
func lockFile(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return ErrLocked
	}
	return err
}

// syncDir flushes a directory entry so a newly created file survives a crash.
func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- caller-supplied ledger path
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}
