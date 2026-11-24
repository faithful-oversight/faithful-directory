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
const noFollow = syscall.O_NOFOLLOW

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
