// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"slices"
	"sync"
	"testing"
)

// TestLedgerCheckpointDeliveryOrderIsFixedUnderTheLock forces the interleaving
// that used to reorder OnCheckpoint calls. Goroutine A stores checkpoint 1 and
// releases the ledger lock but has not started delivering; goroutine B then
// stores checkpoint 2 and delivers. The queue is filled under the lock, so B
// must deliver 1 before 2. The test drives the two halves of Append by hand,
// so it needs no sleeps and no scheduler luck.
func TestLedgerCheckpointDeliveryOrderIsFixedUnderTheLock(t *testing.T) {
	t.Parallel()
	for _, panicFirst := range []bool{false, true} {
		var mu sync.Mutex
		var seen []uint64
		fired := false
		l, err := Open(t.Context(), Config{
			Store: NewMemoryStore(), Clock: NewManualClock(testEpoch), Signer: testSigner(t, "k1"),
			Pseudonymizer: testPseudonymizer(t), CheckpointEvery: 1, Entropy: &seqReader{n: 1 << 40},
			OnCheckpoint: func(c Checkpoint) {
				mu.Lock()
				seen = append(seen, c.Seq)
				boom := panicFirst && !fired
				fired = true
				mu.Unlock()
				if boom {
					panic("callback failed")
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		d := testDefaults()
		clock := NewManualClock(testEpoch)

		// A: the locked half of Append only (stores event 1 and checkpoint 1).
		ea, err := normalizeEvent(buildSample(t, d, clock, ActionUserCreate))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.appendLocked(t.Context(), ea); err != nil {
			t.Fatal(err)
		}
		// B: a whole Append (stores event 2 and checkpoint 2, then delivers).
		func() {
			defer func() { _ = recover() }() // the first callback may panic
			_, _ = l.Append(t.Context(), buildSample(t, d, clock, ActionUserCreate))
		}()
		// A resumes and delivers whatever is still queued.
		l.deliver()

		mu.Lock()
		got := slices.Clone(seen)
		mu.Unlock()
		if !slices.Equal(got, []uint64{1, 2}) {
			t.Errorf("panicFirst=%v: callbacks %v, want [1 2]", panicFirst, got)
		}
	}
}
