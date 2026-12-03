// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

// Command fdlint holds the repository's own checks, the ones no off-the-shelf
// tool provides. It uses only the standard library, so it adds nothing to the
// supply chain, and scripts/check.sh runs it in CI and locally.
//
// Subcommands:
//
//	fdlint rules     [-policy file] [-format text|github] [path...]
//	fdlint spdx      [-format text|github] [path...]
//	fdlint coverage  -profile file -thresholds file [-module path]
//	fdlint licenses  -policy file
//
// rules reports forbidden patterns found with go/ast and a few comment checks.
// spdx requires the SPDX header on every source file. coverage enforces the
// per-package statement coverage gate. licenses checks Go module licenses
// against an allow list. Each prints findings, one per line, and exits 1 when
// there are any, 2 on a usage error and 3 when it cannot do its job.
//
// Invariants: fdlint never writes to the repository, never makes a network
// request, and treats unreadable or unparsable input as a failure, never as a
// pass.
package main
