// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package config

import "os"

// noFollow is zero where O_NOFOLLOW does not exist (Windows).
const (
	noFollow = 0
	nonBlock = 0
)

func isSymlinkOpenError(error) bool { return false }

// preOpenCheck is the best available symlink defence on platforms without
// O_NOFOLLOW: refuse a symlink seen at check time. A swap between this check
// and the open is possible there; deployments must restrict directory ACLs.
func preOpenCheck(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return unsafef("%s is a symbolic link", path)
	}
	return nil
}

// checkOwner is not enforced: Windows ownership is expressed as ACLs, which
// are not inspected.
func checkOwner(string, os.FileInfo) error { return nil }

// checkLinks is not enforced on this platform.
func checkLinks(string, os.FileInfo) error { return nil }
