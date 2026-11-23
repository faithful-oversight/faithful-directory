// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package audit

import "os"

// lockFile is a no-op where advisory locks are unavailable. On these
// platforms the operator must ensure a single writer per ledger.
func lockFile(*os.File) error { return nil }

// syncDir is a no-op where directories cannot be opened for syncing.
func syncDir(string) error { return nil }
