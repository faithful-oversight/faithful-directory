// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package config

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// noFollow makes open fail when the final path component is a symlink.
// nonBlock makes opening a FIFO return at once instead of waiting for a
// writer; the handle is then rejected as not regular before any read.
const (
	noFollow = syscall.O_NOFOLLOW
	nonBlock = syscall.O_NONBLOCK
)

// isSymlinkOpenError reports whether err is what open returns for a symlink
// under O_NOFOLLOW (ELOOP on Linux and macOS, EMLINK on FreeBSD).
func isSymlinkOpenError(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK)
}

// preOpenCheck is unnecessary where O_NOFOLLOW is honored.
func preOpenCheck(string) error { return nil }

// checkOwner requires the file to belong to the effective user or to root,
// so a file another unprivileged account owns (and can rewrite) is refused.
// It inspects the opened handle's metadata.
func checkOwner(path string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if uid := int(st.Uid); uid != 0 && uid != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d; it must be owned by root or the service user (uid %d)", path, uid, os.Geteuid())
	}
	return nil
}

// checkLinks refuses a secret that has more than one hard link: another name
// for the same inode could be re-permissioned or replaced from a directory
// the service does not control.
func checkLinks(path string, fi os.FileInfo) error {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
		return fmt.Errorf("%s has %d hard links; a secret file must have exactly one", path, st.Nlink)
	}
	return nil
}
