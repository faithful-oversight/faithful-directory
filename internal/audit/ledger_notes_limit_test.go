// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"errors"
	"testing"
	"time"
)

func noteLedgerConfig(t *testing.T, store Store, clock *ManualClock, signer Signer, every uint64) Config {
	t.Helper()
	return Config{
		Store: store, Clock: clock, Signer: signer, Pseudonymizer: testPseudonymizer(t),
		CheckpointEvery: every, CheckpointInterval: -1, Entropy: &seqReader{n: 1 << 40},
	}
}

// G3s-01: audit.checkpoint notes count toward MaxUnanchored. Open counts every
// event after the last checkpoint, so more than MaxUnanchored notes followed
// by a crash must not leave a ledger that Open refuses: the note that would
// pass the limit is refused, and the ledger still opens.
func TestCheckpointNotesCountTowardMaxUnanchored(t *testing.T) {
	t.Parallel()
	const every = 4
	store := NewMemoryStore()
	clock := NewManualClock(testEpoch)
	cfg := noteLedgerConfig(t, store, clock, testSigner(t, "k1"), every)
	l, err := Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	fillLedger(t, l, clock, every) // a checkpoint at seq 4 leaves no tail
	if got := l.Head().CheckpointSeq; got != every {
		t.Fatalf("checkpoint at %d, want %d", got, every)
	}
	note := func() error {
		clock.Advance(time.Second)
		_, err := l.Append(t.Context(), buildSample(t, testDefaults(), clock, ActionAuditCheckpoint))
		return err
	}
	for i := range every { // up to MaxUnanchored (== every) notes
		if err := note(); err != nil {
			t.Fatalf("note %d within the limit: %v", i, err)
		}
	}
	if err := note(); !errors.Is(err, ErrCheckpointOverdue) { // MaxUnanchored + 1
		t.Fatalf("the note past the limit: %v", err)
	}
	if got := l.Head().Seq; got != 2*every {
		t.Errorf("a refused note advanced the head to %d", got)
	}
	// Crash: the ledger is dropped without Close, then the service restarts.
	cfg.Entropy = &seqReader{n: 1 << 41}
	l2, err := Open(t.Context(), cfg)
	if err != nil {
		t.Fatalf("a ledger with MaxUnanchored notes after a checkpoint cannot be reopened: %v", err)
	}
	if l2.Head().Seq != 2*every {
		t.Errorf("head %d after reopen", l2.Head().Seq)
	}
	// A refused note is not a failed ledger: an ordinary event signs the
	// checkpoint that clears the tail, and notes are accepted again.
	l = l2
	fillLedger(t, l, clock, 1)
	if l.Head().CheckpointSeq <= every {
		t.Error("the ordinary event at the limit did not sign a checkpoint")
	}
	if err := note(); err != nil {
		t.Fatalf("note after the checkpoint: %v", err)
	}
	// However many notes arrive, the tail never passes the limit.
	for range 10 * every {
		_ = note() // refusals are expected once the tail is full
		if tail := l.Head().Seq - l.Head().CheckpointSeq; tail > every {
			t.Fatalf("unanchored tail of %d exceeds MaxUnanchored %d", tail, every)
		}
	}
	cfg.Entropy = &seqReader{n: 1 << 42}
	if _, err := Open(t.Context(), cfg); err != nil {
		t.Fatalf("reopen after many notes: %v", err)
	}
}

// A note is refused at the limit even when a checkpoint could be signed:
// signing from a note would let OnCheckpoint callbacks, which write the notes,
// call each other without end when the limit is small.
func TestCheckpointNotesDoNotSignCheckpoints(t *testing.T) {
	t.Parallel()
	store := NewMemoryStore()
	clock := NewManualClock(testEpoch)
	l, err := Open(t.Context(), noteLedgerConfig(t, store, clock, testSigner(t, "k1"), 1))
	if err != nil {
		t.Fatal(err)
	}
	fillLedger(t, l, clock, 1) // checkpoint at 1
	note := func() error {
		clock.Advance(time.Second)
		_, err := l.Append(t.Context(), buildSample(t, testDefaults(), clock, ActionAuditCheckpoint))
		return err
	}
	if err := note(); err != nil {
		t.Fatal(err)
	}
	before := len(mustCheckpoints(t, store))
	if err := note(); !errors.Is(err, ErrCheckpointOverdue) {
		t.Fatalf("second note with MaxUnanchored 1: %v", err)
	}
	if after := len(mustCheckpoints(t, store)); after != before {
		t.Errorf("a refused note signed %d checkpoints", after-before)
	}
}
