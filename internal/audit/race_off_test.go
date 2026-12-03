// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !race

package audit

// sparseRepairSize is the file size TestRepairTruncatedTailLargeSparseFile
// uses: 1 GiB, 1,024 times the 1 MiB allocation budget the test asserts.
const sparseRepairSize = int64(1) << 30
