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
	// only on demand.
	CheckpointEvery uint64
	// MaxUnanchored makes Append fail closed when this many events follow the
	// last checkpoint and a new one cannot be signed. Zero means four times
	// CheckpointEvery, or unlimited when CheckpointEvery is zero.
	MaxUnanchored uint64
	// TrustedKeys lists additional (for example retired) checkpoint keys by
	// key ID, used when verifying existing records at Open.
	TrustedKeys map[string]ed25519.PublicKey
	// OnCheckpoint is called, under the ledger lock, after each checkpoint is
	// stored. Callers use it to emit an audit.checkpoint event.
	OnCheckpoint func(Checkpoint)
	// Entropy supplies randomness for checkpoint IDs. Nil means crypto/rand.
	Entropy io.Reader
}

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
	if cfg.MaxUnanchored == 0 && cfg.CheckpointEvery > 0 {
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
	v := NewVerifier(VerifyOptions{PublicKeys: keys, Pseudonymizer: cfg.Pseudonymizer}, cps)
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
func (l *Ledger) Append(ctx context.Context, e Event) (Event, error) {
	if err := ctx.Err(); err != nil {
		return Event{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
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
	e.Integrity = Integrity{Seq: l.seq + 1, PrevHash: l.hash, CheckpointID: l.cpID, KeyID: l.cfg.Signer.KeyID()}
	hash, info, err := computeHash(e, l.cfg.Pseudonymizer)
	if err != nil {
		return Event{}, fmt.Errorf("audit: hashing event: %w", err)
	}
	if info.resolved != info.plaintext {
		// Some personal-data field already looks like a token: a caller is
		// either replaying a pseudonymized copy or trying to smuggle in a value
		// that nobody holding the key could ever check.
		return Event{}, fmt.Errorf("%w: personal data fields hold pseudonym tokens", ErrInvalidEvent)
	}
	e.Integrity.Hash = hash
	if err := l.cfg.Store.AppendEvent(ctx, e); err != nil {
		l.failed = err
		return Event{}, fmt.Errorf("%w: %w", ErrPersist, err)
	}
	l.seq, l.hash = e.Integrity.Seq, hash
	if every := l.cfg.CheckpointEvery; every > 0 && l.seq-l.cpSeq >= every {
		if _, err := l.checkpointLocked(ctx); err != nil {
			l.cpErr = err
		}
	}
	return e, nil
}

// Checkpoint signs and stores a checkpoint at the current tip. If the tip is
// already checkpointed it returns that checkpoint again.
func (l *Ledger) Checkpoint(ctx context.Context) (Checkpoint, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed != nil {
		return Checkpoint{}, fmt.Errorf("%w: %w", ErrLedgerFailed, l.failed)
	}
	return l.checkpointLocked(ctx)
}

func (l *Ledger) checkpointLocked(ctx context.Context) (Checkpoint, error) {
	if l.seq == 0 {
		return Checkpoint{}, ErrEmptyLedger
	}
	if l.cpSeq == l.seq {
		return l.lastCheckpoint(ctx)
	}
	now := l.cfg.Clock.Now()
	ns := now.UnixNano()
	if ns < l.lastTime {
		ns = l.lastTime // never let checkpoint times go backwards after a clock step
	}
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
	if l.cfg.OnCheckpoint != nil {
		l.cfg.OnCheckpoint(c)
	}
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
