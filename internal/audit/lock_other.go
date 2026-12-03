// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package audit

import (
	"fmt"
	"os"
)

// openFlags are added to every open of a ledger file. There are none here.
const openFlags = 0

// checkStoreFile only checks for a regular file: Unix permission bits and
// ownership do not exist on these platforms (see the ledger documentation).
func checkStoreFile(fi os.FileInfo, path string) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("audit: %s is not a regular file", path)
	}
	return nil
}

// lockFile is a no-op where advisory locks are unavailable. On these
// platforms the operator must ensure a single writer per ledger.
func lockFile(*os.File) error { return nil }

// syncDir is a no-op where directories cannot be opened for syncing.
func syncDir(string) error { return nil }
