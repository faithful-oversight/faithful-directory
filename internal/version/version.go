// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

// Package version holds build identity for every Faithful Directory binary.
//
// The three variables are set at link time:
//
//	go build -ldflags "-X github.com/faithful-oversight/faithful-directory/internal/version.Version=v1.2.3 \
//	  -X github.com/faithful-oversight/faithful-directory/internal/version.Commit=$(git rev-parse HEAD) \
//	  -X github.com/faithful-oversight/faithful-directory/internal/version.Date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
//
// This package is deliberately tiny and stable: other binaries (for example
// fdirctl) import it, so its exported names must not change.
package version

import "fmt"

// Build identity. Overridden with -ldflags -X; the defaults mark an
// unstamped development build.
var (
	// Version is the release version, for example "v1.2.3".
	Version = "dev"
	// Commit is the source revision the binary was built from.
	Commit = "unknown"
	// Date is the UTC build time in RFC 3339 form.
	Date = "unknown"
)

// String returns a single-line description such as
// "v1.2.3 (commit abc123, built 2026-11-22T00:00:00Z)".
func String() string {
	return fmt.Sprintf("%s (commit %s, built %s)", Version, Commit, Date)
}
