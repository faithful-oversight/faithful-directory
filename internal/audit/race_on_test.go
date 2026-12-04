// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

//go:build race

package audit

// sparseRepairSize is the file size TestRepairTruncatedTailLargeSparseFile
// uses. The race detector makes every block read about 30 times slower, so
// under -race the file is 128 MiB; the memory assertion (under 1 MiB) is the
// same, and the default build uses 1 GiB.
const sparseRepairSize = int64(128) << 20
