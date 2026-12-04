// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"errors"
	"os"
	"runtime"
	"slices"
	"strconv"
	"testing"
)

// writeLedgerFile writes data to a fresh private file and returns its path.
func writeLedgerFile(tb testing.TB, data []byte) string {
	tb.Helper()
	ev, _ := fsPaths(tb)
	if err := os.WriteFile(ev, data, 0o600); err != nil {
		tb.Fatal(err)
	}
	return ev
}

func TestRepairTruncatedTailCases(t *testing.T) {
	t.Parallel()
	line := []byte(`{"a":1}` + "\n")
	long := func(n int) []byte { return bytes.Repeat([]byte("x"), n) }
	type repairCase struct {
		name string
		data []byte
		keep int // bytes that must remain
	}
	fixed := []repairCase{
		{"empty file", nil, 0},
		{"complete file", bytes.Repeat(line, 3), len(line) * 3},
		{"only a newline", []byte("\n"), 1},
		{"partial last line", append(bytes.Repeat(line, 2), []byte(`{"a":`)...), len(line) * 2},
		{"partial last line of one byte", append(bytes.Repeat(line, 2), 'x'), len(line) * 2},
		{"no newline at all", []byte(`{"a":1`), 0},
		{"no newline at all, longer than a block", long(3*repairBlock + 5), 0},
		{"partial line spans several blocks", append(bytes.Clone(line), long(3*repairBlock+17)...), len(line)},
		{"complete line spans several blocks", append(append(long(3*repairBlock), '\n'), long(9)...), 3*repairBlock + 1},
		{"intact file with a line spanning several blocks", append(long(3*repairBlock), '\n'), 3*repairBlock + 1},
	}
	// The newline sits just before, on and just after the block boundaries.
	tails := []int{repairBlock - 1, repairBlock, repairBlock + 1, 2 * repairBlock, 2*repairBlock + 1}
	boundary := make([]repairCase, 0, len(tails))
	for _, tail := range tails {
		boundary = append(boundary, repairCase{"suffix of " + strconv.Itoa(tail) + " bytes", append(bytes.Clone(line), long(tail)...), len(line)})
	}
	for _, tc := range slices.Concat(fixed, boundary) {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := writeLedgerFile(t, tc.data)
			n, err := RepairTruncatedTail(path)
			if err != nil {
				t.Fatal(err)
			}
			if want := int64(len(tc.data) - tc.keep); n != want {
				t.Errorf("removed %d bytes, want %d", n, want)
			}
			if got := readFileT(t, path); !bytes.Equal(got, tc.data[:tc.keep]) {
				t.Errorf("file holds %d bytes after repair, want the first %d unchanged", len(got), tc.keep)
			}
			// Repair is idempotent.
			if n, err := RepairTruncatedTail(path); err != nil || n != 0 {
				t.Errorf("second repair: %d, %v", n, err)
			}
		})
	}
}

// TestRepairTruncatedTailLargeSparseFile checks that repair stays within a
// fixed amount of memory on a file far larger than that: a sparse file (1 GiB,
// or 128 MiB under the race detector) made of one complete record and a hole.
// The hole is an unterminated suffix longer than any record, so repair must
// refuse it with ErrCorrupt and leave the file as it was.
func TestRepairTruncatedTailLargeSparseFile(t *testing.T) {
	if testing.Short() {
		t.Skip("makes a 1 GiB sparse file")
	}
	const size = sparseRepairSize
	record := []byte(`{"a":1}` + "\n")
	path := writeLedgerFile(t, record)
	if err := os.Truncate(path, size); err != nil {
		t.Skipf("filesystem cannot make a large sparse file: %v", err)
	}

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	n, err := RepairTruncatedTail(path)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("repair of a %d byte unterminated suffix: %v, want ErrCorrupt", size-int64(len(record)), err)
	}
	if n != 0 {
		t.Errorf("removed %d bytes, want 0", n)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() != size {
		t.Errorf("size after a refused repair is %d, want %d (unchanged)", fi.Size(), size)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 1<<20 {
		t.Errorf("repair allocated %d bytes for a %d byte file; memory must not grow with file size", got, size)
	}
}

// TestRepairTruncatedTailRecordSizeLimit checks the boundary: an unterminated
// suffix of up to maxRecordBytes is a partial append and is cut; one byte more
// is refused and nothing is removed.
func TestRepairTruncatedTailRecordSizeLimit(t *testing.T) {
	t.Parallel()
	line := []byte(`{"a":1}` + "\n")
	for _, tc := range []struct {
		suffix int
		refuse bool
	}{{maxRecordBytes - 1, false}, {maxRecordBytes, false}, {maxRecordBytes + 1, true}} {
		t.Run(strconv.Itoa(tc.suffix), func(t *testing.T) {
			t.Parallel()
			data := append(bytes.Clone(line), bytes.Repeat([]byte("x"), tc.suffix)...)
			path := writeLedgerFile(t, data)
			n, err := RepairTruncatedTail(path)
			got := readFileT(t, path)
			if tc.refuse {
				if !errors.Is(err, ErrCorrupt) || n != 0 || !bytes.Equal(got, data) {
					t.Fatalf("suffix of %d bytes: removed %d, err %v, file changed %v; want ErrCorrupt and no change", tc.suffix, n, err, !bytes.Equal(got, data))
				}
				return
			}
			if err != nil || n != int64(tc.suffix) || !bytes.Equal(got, line) {
				t.Fatalf("suffix of %d bytes: removed %d, err %v; want it cut back to the complete record", tc.suffix, n, err)
			}
		})
	}
}

// TestRepairTruncatedTailAllocationsBounded checks that the allocation count
// and volume do not depend on how much the incomplete suffix holds.
func TestRepairTruncatedTailAllocationsBounded(t *testing.T) {
	small := writeLedgerFile(t, []byte("{}\n{"))
	big := writeLedgerFile(t, append([]byte("{}\n"), bytes.Repeat([]byte("x"), 8*repairBlock)...))
	// The intact file the repair leaves behind is repaired again each run:
	// restore the suffix so every run does the same work.
	run := func(path string, suffix []byte) float64 {
		return testing.AllocsPerRun(5, func() {
			appendBytes(t, path, suffix)
			if _, err := RepairTruncatedTail(path); err != nil {
				t.Fatal(err)
			}
		})
	}
	a := run(small, []byte("{"))
	b := run(big, bytes.Repeat([]byte("x"), 8*repairBlock))
	// appendBytes allocates a few times itself; both runs share that cost,
	// so the two counts must match to within a small constant.
	if diff := b - a; diff > 4 || diff < -4 {
		t.Errorf("allocations depend on the suffix size: %v for a small suffix, %v for a large one", a, b)
	}
}
