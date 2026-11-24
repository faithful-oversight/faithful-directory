// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// Config configures Open.
type Config struct {
	// Store holds the records. Required.
	Store Store
	// Clock stamps checkpoints. Nil means SystemClock.
	Clock Clock
	// Signer signs checkpoints and names the key recorded in events. Required.
	Signer Signer
	// Pseudonymizer is required to hash events that declare personal data.
	Pseudonymizer *Pseudonymizer
	// Catalog validates events. Nil means DefaultCatalog.
	Catalog *Catalog
	// CheckpointEvery signs a checkpoint after this many events. Zero means
	// DefaultCheckpointEvery; a ledger always checkpoints, because events
	// that no signature covers cannot be told from a rewritten tail.
	CheckpointEvery uint64
	// MaxUnanchored makes Append fail closed when this many events follow the
	// last checkpoint and a new one cannot be signed, and is the longest
	// unanchored tail Open accepts. Zero means four times CheckpointEvery.
	MaxUnanchored uint64
	// TrustedHead, when set, makes Open fail unless the store holds an event
	// with exactly this sequence number and hash. Supply the newest
	// audit.checkpoint (or any earlier head) that a copy held off this host
	// recorded: it is what exposes a ledger that was truncated or rewritten
	// together with its checkpoints.
	TrustedHead *TrustedHead
	// TrustedKeys lists additional (for example retired) checkpoint keys by
	// key ID, used when verifying existing records at Open.
	TrustedKeys map[string]ed25519.PublicKey
	// OnCheckpoint is called after each checkpoint is stored, after the ledger
	// lock is released, so it may call Append (for example to emit an
	// audit.checkpoint event). Calls made for one Append or Checkpoint run in
	// order on the calling goroutine before it returns; calls from different
	// goroutines may interleave.
	OnCheckpoint func(Checkpoint)
	// Entropy supplies randomness for checkpoint IDs. Nil means crypto/rand.
	Entropy io.Reader
}

// DefaultCheckpointEvery is the checkpoint cadence when Config.CheckpointEvery is zero.
const DefaultCheckpointEvery = 256

// Head describes the ledger tip.
type Head struct {
	Seq           uint64
	Hash          string
	CheckpointSeq uint64
}

// Ledger is the append-only hash chain. Appends are serialized. If a write
// to the store fails, the ledger fails closed: every later Append returns
// ErrLedgerFailed until the ledger is reopened, because the store may hold a
// partial record.
type Ledger struct {
	mu  sync.Mutex
	cfg Config
	gen *UUIDv7Generator

	seq      uint64
	hash     string
	cpID     string
	cpSeq    uint64
	lastTime int64 // UnixNano of the newest checkpoint; checkpoint times never go backwards
	failed   error
	cpErr    error
	pending  []Checkpoint // stored checkpoints whose OnCheckpoint call is due
}

// Open verifies every record already in the store and returns a Ledger
// positioned at its end. It refuses a store whose chain does not verify
// (ErrChainInvalid), including truncated or reordered records, bad
// signatures and unknown checkpoint keys.
func Open(ctx context.Context, cfg Config) (*Ledger, error) {
	if cfg.Store == nil {
		return nil, errors.New("audit: Config.Store is required")
	}
	if cfg.Signer == nil {
		return nil, errors.New("audit: Config.Signer is required")
	}
	if cfg.Clock == nil {
		cfg.Clock = SystemClock()
	}
	if cfg.Catalog == nil {
		cfg.Catalog = DefaultCatalog()
	}
	if cfg.CheckpointEvery == 0 {
		cfg.CheckpointEvery = DefaultCheckpointEvery
	}
	if cfg.MaxUnanchored == 0 {
		cfg.MaxUnanchored = 4 * cfg.CheckpointEvery
	}
	l := &Ledger{cfg: cfg, gen: NewUUIDv7Generator(cfg.Entropy), hash: GenesisPrevHash}

	keys := map[string]ed25519.PublicKey{cfg.Signer.KeyID(): cfg.Signer.PublicKey()}
	for id, k := range cfg.TrustedKeys {
		if _, own := keys[id]; !own {
			keys[id] = k
		}
	}
	res, cps, err := verifyStore(ctx, cfg, keys)
	if err != nil {
		return nil, err
	}
	if res.LastSeq > 0 {
		l.seq, l.hash = res.LastSeq, res.LastHash
	}
	if n := len(cps); n > 0 {
		l.cpID, l.cpSeq = cps[n-1].CheckpointID, cps[n-1].Seq
		l.lastTime = cps[n-1].Time.UnixNano()
	}
	return l, nil
}

// errStopReading ends a store scan at the first verification failure.
var errStopReading = errors.New("audit: stop reading")

// verifyStore replays the whole store through a Verifier.
func verifyStore(ctx context.Context, cfg Config, keys map[string]ed25519.PublicKey) (VerifyResult, []Checkpoint, error) {
	var cps []Checkpoint
	err := cfg.Store.ReadCheckpoints(ctx, func(c Checkpoint) error { cps = append(cps, c); return nil })
	if err != nil {
		return VerifyResult{}, nil, fmt.Errorf("audit: reading checkpoints: %w", err)
	}
	v := NewVerifier(VerifyOptions{
		PublicKeys: keys, Pseudonymizer: cfg.Pseudonymizer,
		AllowUnanchored: cfg.MaxUnanchored, ExpectHead: cfg.TrustedHead,
	}, cps)
	err = cfg.Store.ReadEvents(ctx, func(e Event) error {
		if v.Event(e) != nil {
			return errStopReading
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStopReading) {
		return VerifyResult{}, nil, fmt.Errorf("audit: reading events: %w", err)
	}
	res := v.Finish()
	if !res.OK {
		return VerifyResult{}, nil, fmt.Errorf("%w: %s", ErrChainInvalid, res.Failure)
	}
	return res, cps, nil
}

// Head returns the current tip.
func (l *Ledger) Head() Head {
	l.mu.Lock()
	defer l.mu.Unlock()
	return Head{Seq: l.seq, Hash: l.hash, CheckpointSeq: l.cpSeq}
}

// CheckpointErr returns the most recent error from signing a checkpoint
// after an Append, or nil. The event itself was stored; the checkpoint is
// retried on the next Append.
func (l *Ledger) CheckpointErr() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cpErr
}

// Append validates e, chains it, and persists it. It returns the sealed
// event. If it returns an error the event was not recorded, and the caller
// must abort the action it describes (fail closed).
//
// The event is serialized exactly once. That text is parsed back with the
// strict reader, the hash is computed from what was parsed, and the stored
// line is the serialization of the parsed event, so what is hashed, what is
// written and what a later reader sees are the same. An event that cannot
// survive that round trip, or whose record would exceed the size limit, is
// rejected before anything is written. The returned event is that parsed
// copy; it shares no memory with e.
func (l *Ledger) Append(ctx context.Context, e Event) (Event, error) {
	if err := ctx.Err(); err != nil {
		return Event{}, err
	}
	sealed, due, err := l.appendLocked(ctx, e)
	l.deliver(due)
	return sealed, err
}

func (l *Ledger) appendLocked(ctx context.Context, e Event) (Event, []Checkpoint, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	sealed, err := l.appendEvent(ctx, e)
	return sealed, l.takePending(), err
}

func (l *Ledger) takePending() []Checkpoint {
	due := l.pending
	l.pending = nil
	return due
}

// deliver runs OnCheckpoint for checkpoints stored under the lock.
func (l *Ledger) deliver(due []Checkpoint) {
	if l.cfg.OnCheckpoint == nil {
		return
	}
	for _, c := range due {
		l.cfg.OnCheckpoint(c)
	}
}

// sealRecord chains e, normalizes it through its own serialization and
// returns the sealed event with its hash.
func (l *Ledger) sealRecord(e Event) (Event, error) {
	e.Integrity = Integrity{Seq: l.seq + 1, PrevHash: l.hash, CheckpointID: l.cpID, KeyID: l.cfg.Signer.KeyID()}
	raw, err := marshalRecord(e)
	if err != nil {
		return Event{}, fmt.Errorf("%w: %w", ErrInvalidEvent, err)
	}
	parsed, err := ParseEvent(raw)
	if err != nil {
		return Event{}, fmt.Errorf("%w: the event does not survive a write and read: %w", ErrInvalidEvent, err)
	}
	hash, info, err := computeHash(parsed, l.cfg.Pseudonymizer)
	if err != nil {
		return Event{}, fmt.Errorf("audit: hashing event: %w", err)
	}
	if info.resolved != info.plaintext {
		// Some personal-data field already looks like a token: a caller is
		// either replaying a pseudonymized copy or trying to smuggle in a value
		// that nobody holding the key could ever check.
		return Event{}, fmt.Errorf("%w: personal data fields hold pseudonym tokens", ErrInvalidEvent)
	}
	parsed.Integrity.Hash = hash
	final, err := marshalRecord(parsed)
	if err != nil {
		return Event{}, fmt.Errorf("%w: %w", ErrInvalidEvent, err)
	}
	if len(final)+1 > maxRecordBytes {
		return Event{}, fmt.Errorf("%w: the record is %d bytes, the limit is %d", ErrRecordTooLarge, len(final)+1, maxRecordBytes)
	}
	return parsed, nil
}

func (l *Ledger) appendEvent(ctx context.Context, e Event) (Event, error) {
	if l.failed != nil {
		return Event{}, fmt.Errorf("%w: %w", ErrLedgerFailed, l.failed)
	}
	if e.Integrity != (Integrity{}) {
		return Event{}, ErrAlreadySealed
	}
	if e.Privacy.Pseudonymized {
		return Event{}, fmt.Errorf("%w: privacy.pseudonymized is set on an event that has not been chained", ErrInvalidEvent)
	}
	if err := l.cfg.Catalog.Validate(e); err != nil {
		return Event{}, err
	}
	if limit := l.cfg.MaxUnanchored; limit > 0 && l.seq-l.cpSeq >= limit {
		if _, err := l.checkpointLocked(ctx); err != nil {
			return Event{}, fmt.Errorf("%w: %w", ErrCheckpointOverdue, err)
		}
	}
	sealed, err := l.sealRecord(e)
	if err != nil {
		return Event{}, err
	}
	if err := l.cfg.Store.AppendEvent(ctx, sealed); err != nil {
		if errors.Is(err, ErrRecordTooLarge) {
			return Event{}, err // refused before any byte was written
		}
		l.failed = err
		return Event{}, fmt.Errorf("%w: %w", ErrPersist, err)
	}
	l.seq, l.hash = sealed.Integrity.Seq, sealed.Integrity.Hash
	if every := l.cfg.CheckpointEvery; every > 0 && l.seq-l.cpSeq >= every {
		if _, err := l.checkpointLocked(ctx); err != nil {
			l.cpErr = err
		}
	}
	return sealed, nil
}

// Checkpoint signs and stores a checkpoint at the current tip. If the tip is
// already checkpointed it returns that checkpoint again.
func (l *Ledger) Checkpoint(ctx context.Context) (Checkpoint, error) {
	c, due, err := l.checkpointUnderLock(ctx)
	l.deliver(due)
	return c, err
}

func (l *Ledger) checkpointUnderLock(ctx context.Context) (Checkpoint, []Checkpoint, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed != nil {
		return Checkpoint{}, nil, fmt.Errorf("%w: %w", ErrLedgerFailed, l.failed)
	}
	c, err := l.checkpointLocked(ctx)
	return c, l.takePending(), err
}

func (l *Ledger) checkpointLocked(ctx context.Context) (Checkpoint, error) {
	if l.seq == 0 {
		return Checkpoint{}, ErrEmptyLedger
	}
	if l.cpSeq == l.seq {
		return l.lastCheckpoint(ctx)
	}
	now := l.cfg.Clock.Now()
	// Never let checkpoint times go backwards after a clock step.
	ns := max(now.UnixNano(), l.lastTime)
	t := utc(now)
	if ns != now.UnixNano() {
		t = utc(time.Unix(0, ns))
	}
	id, err := l.gen.Next(t)
	if err != nil {
		return Checkpoint{}, err
	}
	c := Checkpoint{
		Schema: SchemaCheckpointV1, CheckpointID: id, PrevCheckpointID: l.cpID,
		Seq: l.seq, Hash: l.hash, Time: t, KeyID: l.cfg.Signer.KeyID(), Alg: AlgEd25519,
	}
	c, err = c.signed(ctx, l.cfg.Signer)
	if err != nil {
		return Checkpoint{}, err
	}
	if err := l.cfg.Store.AppendCheckpoint(ctx, c); err != nil {
		l.failed = err
		return Checkpoint{}, fmt.Errorf("%w: %w", ErrPersist, err)
	}
	l.cpID, l.cpSeq, l.lastTime = id, c.Seq, t.UnixNano()
	l.cpErr = nil
	l.pending = append(l.pending, c)
	return c, nil
}

// lastCheckpoint reads back the newest stored checkpoint.
func (l *Ledger) lastCheckpoint(ctx context.Context) (Checkpoint, error) {
	var last Checkpoint
	err := l.cfg.Store.ReadCheckpoints(ctx, func(c Checkpoint) error { last = c; return nil })
	if err != nil {
		return Checkpoint{}, fmt.Errorf("audit: reading checkpoints: %w", err)
	}
	return last, nil
}

// Close closes the store.
func (l *Ledger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cfg.Store.Close()
}
