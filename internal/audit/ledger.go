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
	// CheckpointInterval signs a checkpoint when events have waited this long
	// without one, whether the next Append (or Tick, or Run) notices. Zero
	// means DefaultCheckpointInterval; a negative value turns the timer off.
	// Time comes from Clock, so tests can drive it.
	CheckpointInterval time.Duration
	// MaxUnanchored makes Append fail closed when this many events follow the
	// last checkpoint and a new one cannot be signed, and is the longest
	// unanchored tail Open accepts. Zero means CheckpointEvery: the ledger
	// never starts with more unsigned events than one cadence, so a ledger
	// that was rewritten together with its checkpoints is refused unless it is
	// tiny. audit.checkpoint notes count: a note that would pass the limit is
	// refused with ErrCheckpointOverdue (it never signs a checkpoint itself).
	MaxUnanchored uint64
	// TrustedHead, when set, makes Open fail unless the store holds an event
	// with exactly this sequence number and hash. Supply the newest
	// audit.checkpoint (or any earlier head) that a copy held off this host
	// recorded: it is what exposes a ledger that was truncated or rewritten
	// together with its checkpoints. A verified head also anchors the events
	// up to it, as a signature would. A head with Seq 0 declares that the
	// store is new and must be empty.
	TrustedHead *TrustedHead
	// RequireTrustedHead makes Open fail with ErrTrustedHeadRequired when
	// TrustedHead is nil. Production deployments set it: without a head held
	// off the ledger host, whoever can write the ledger files can replace the
	// ledger and its checkpoints, and this service will then sign over the
	// replacement. Development and tests leave it off.
	RequireTrustedHead bool
	// TrustedKeys lists additional (for example retired) checkpoint keys by
	// key ID, used when verifying existing records at Open. A key listed here
	// is a retired key: it may sign no checkpoint after the Signer's key has
	// signed one (so a stolen retired key cannot extend the ledger past its
	// rotation), and TrustedKeyBounds can narrow that further. A config that
	// sets only TrustedKeys keeps working with no change.
	TrustedKeys map[string]ed25519.PublicKey
	// TrustedKeyBounds limits when a key in TrustedKeys may have signed
	// checkpoints: the last checkpoint sequence and, or, the last time. Open
	// refuses a checkpoint signed by that key beyond its bound
	// (checkpoint_key_retired). Every key ID here must be in TrustedKeys, must
	// not be the Signer's key, and must set at least one limit. A bound
	// replaces the implicit rule above for its key: use it for a key that
	// legitimately signed checkpoints after a later key did, for example
	// after a rotation was rolled back. See KeyBound for which limit to set.
	TrustedKeyBounds map[string]KeyBound
	// OnCheckpoint is called once for each checkpoint that is stored, in
	// order, after the ledger lock is released, so it may call Append (for
	// example to emit an audit.checkpoint event). Calls never nest: a
	// checkpoint stored while a callback is running (from an Append the
	// callback made) is delivered after that callback returns, by the
	// goroutine that is already delivering. An audit.checkpoint event does not
	// itself cause a checkpoint, so the documented pattern cannot recurse.
	OnCheckpoint func(Checkpoint)
	// Entropy supplies randomness for checkpoint IDs. Nil means crypto/rand.
	Entropy io.Reader
}

// DefaultCheckpointEvery is the checkpoint cadence when Config.CheckpointEvery is zero.
const DefaultCheckpointEvery = 256

// DefaultCheckpointInterval is how long events may wait for a checkpoint when
// Config.CheckpointInterval is zero.
const DefaultCheckpointInterval = 5 * time.Minute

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
	// afterCopy, when set (tests only), runs once Append holds its private
	// copy of the caller's event, so a test can change the original with no race.
	afterCopy func()
	mu        sync.Mutex
	cfg       Config
	gen       *UUIDv7Generator

	seq      uint64
	hash     string
	cpID     string
	cpSeq    uint64
	lastTime int64 // UnixNano of the newest checkpoint; checkpoint times never go backwards
	sinceNS  int64 // UnixNano when the oldest event without a checkpoint was written (Open's time for a tail found at Open)
	failed   error
	cpErr    error
	closed   bool
	// closing is 1 while Close signs the tail (only audit.checkpoint notes may
	// still be appended, so callbacks can record what they were told) and 2
	// while it signs those notes (nothing may be appended).
	closing int
	// realTail counts the events since the last checkpoint that are not
	// audit.checkpoint notes. A tail of notes alone is not worth a checkpoint:
	// signing it would only invite a new note, and an idle ledger would write
	// a checkpoint and a note at every tick, forever.
	realTail uint64
	pending  []Checkpoint // stored checkpoints whose OnCheckpoint call is due

	dmu        sync.Mutex // guards the delivery queue
	dq         []Checkpoint
	delivering bool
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
	cfg = withDefaults(cfg)
	if cfg.RequireTrustedHead && cfg.TrustedHead == nil {
		return nil, fmt.Errorf("%w: supply Config.TrustedHead (Seq 0 for a new ledger)", ErrTrustedHeadRequired)
	}
	l := &Ledger{cfg: cfg, gen: NewUUIDv7Generator(cfg.Entropy), hash: GenesisPrevHash, sinceNS: cfg.Clock.Now().UnixNano()}

	keys := map[string]ed25519.PublicKey{cfg.Signer.KeyID(): cfg.Signer.PublicKey()}
	for id, k := range cfg.TrustedKeys {
		if _, own := keys[id]; !own {
			keys[id] = k
		}
	}
	if err := checkKeyBounds(cfg); err != nil {
		return nil, err
	}
	res, cps, err := verifyAtOpen(ctx, cfg, keys)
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
	l.realTail = l.seq - l.cpSeq // a tail found at Open is treated as real events
	return l, nil
}

// checkKeyBounds refuses a TrustedKeyBounds entry that cannot do what the
// operator meant: it names an unknown key (a typo would leave the key
// unbounded), names the signing key, or limits nothing.
func checkKeyBounds(cfg Config) error {
	signerID := cfg.Signer.KeyID()
	for id, b := range cfg.TrustedKeyBounds {
		switch {
		case id == signerID:
			return fmt.Errorf("audit: Config.TrustedKeyBounds names the signing key %q; only retired keys have a bound", id)
		case cfg.TrustedKeys[id] == nil:
			return fmt.Errorf("audit: Config.TrustedKeyBounds names %q, which is not in Config.TrustedKeys", id)
		case b.IsZero():
			return fmt.Errorf("audit: Config.TrustedKeyBounds[%q] sets neither LastSeq nor NotAfter", id)
		}
	}
	return nil
}

// withDefaults fills the zero values of cfg.
func withDefaults(cfg Config) Config {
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
		cfg.MaxUnanchored = cfg.CheckpointEvery
	}
	if cfg.CheckpointInterval == 0 {
		cfg.CheckpointInterval = DefaultCheckpointInterval
	}
	return cfg
}

// verifyAtOpen verifies the store under the open-time policy. A trusted head
// with Seq 0 declares a new ledger: the store must then be empty.
func verifyAtOpen(ctx context.Context, cfg Config, keys map[string]ed25519.PublicKey) (VerifyResult, []Checkpoint, error) {
	isNew := cfg.TrustedHead != nil && cfg.TrustedHead.Seq == 0
	if isNew {
		cfg.TrustedHead = nil
	}
	res, cps, err := verifyStore(ctx, cfg, keys)
	if err != nil {
		return VerifyResult{}, nil, err
	}
	if isNew && res.LastSeq != 0 {
		return VerifyResult{}, nil, fmt.Errorf("%w: the trusted head says this ledger is new, but the store holds %d events", ErrChainInvalid, res.LastSeq)
	}
	return res, cps, nil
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
		PublicKeys: keys, KeyBounds: cfg.TrustedKeyBounds, CurrentKeyID: cfg.Signer.KeyID(), Pseudonymizer: cfg.Pseudonymizer,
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
// event. If it returns an error the event was not recorded. Forward work must
// then fail closed: the caller must not perform the action the event
// describes. A safety action that undoes or contains a change already made
// (a rollback or a hold) is the exception: it still proceeds, and the caller
// returns this error beside its result (see docs/architecture/audit-ledger.md
// section 8 and internal/flight/doc.go).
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
	// Everything that depends only on the event, including the secret scan
	// (the costliest check), runs before the lock is taken, so a slow or
	// hostile event delays only its own caller. The lock covers sequencing,
	// hashing and writing.
	if e.Integrity != (Integrity{}) {
		return Event{}, ErrAlreadySealed
	}
	if e.Privacy.Pseudonymized {
		return Event{}, fmt.Errorf("%w: privacy.pseudonymized is set on an event that has not been chained", ErrInvalidEvent)
	}
	// Work on a private copy from here on. The caller's event holds maps,
	// slices and pointers it may still change, even while this call waits
	// for the lock; what is validated, serialized and hashed must be the
	// same bytes.
	e, err := normalizeEvent(e)
	if err != nil {
		return Event{}, err
	}
	if l.afterCopy != nil {
		l.afterCopy()
	}
	if err := l.cfg.Catalog.Validate(e); err != nil {
		return Event{}, err
	}
	sealed, err := l.appendLocked(ctx, e)
	l.deliver()
	return sealed, err
}

func (l *Ledger) appendLocked(ctx context.Context, e Event) (Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	sealed, err := l.appendEvent(ctx, e)
	l.queuePending()
	return sealed, err
}

// queuePending moves the checkpoints stored under l.mu into the delivery queue.
// The caller holds l.mu, so the queue order is the checkpoint order: queueing
// after the lock is released would let two goroutines swap their batches.
// Lock order is l.mu, then dmu; delivery never takes l.mu.
func (l *Ledger) queuePending() {
	due := l.pending
	l.pending = nil
	if l.cfg.OnCheckpoint != nil && len(due) > 0 {
		l.dmu.Lock()
		l.dq = append(l.dq, due...)
		l.dmu.Unlock()
	}
}

// deliver runs OnCheckpoint for checkpoints stored under the lock. Only one
// goroutine delivers at a time, and a checkpoint stored from inside a
// callback is queued, not delivered recursively: the delivering goroutine
// calls it after the current callback returns.
//
// The queue is filled by queuePending under the ledger lock. deliver only
// drains it, and it drains whatever is queued even when the caller stored
// nothing itself, so work left behind by a panicking callback is picked up by
// the next call.
func (l *Ledger) deliver() {
	if l.cfg.OnCheckpoint == nil {
		return
	}
	l.dmu.Lock()
	if l.delivering {
		l.dmu.Unlock()
		return
	}
	l.delivering = true
	for len(l.dq) > 0 {
		c := l.dq[0]
		l.dq = l.dq[1:]
		l.dmu.Unlock()
		l.callOnCheckpoint(c)
		l.dmu.Lock()
	}
	l.delivering = false
	l.dmu.Unlock()
}

// callOnCheckpoint calls the callback and, if it panics, lets a later
// delivery start again before the panic continues.
func (l *Ledger) callOnCheckpoint(c Checkpoint) {
	done := false
	defer func() {
		if !done {
			l.dmu.Lock()
			l.delivering = false
			l.dmu.Unlock()
		}
	}()
	l.cfg.OnCheckpoint(c)
	done = true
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

// appendEvent chains and stores e, which Append has already validated.
func (l *Ledger) appendEvent(ctx context.Context, e Event) (Event, error) {
	// An audit.checkpoint event is the record a checkpoint callback writes
	// about a checkpoint: it never causes another checkpoint, so that pattern
	// cannot recurse, and the next ordinary event signs over it.
	isCheckpointNote := e.Action == ActionAuditCheckpoint
	if l.refusesAppends(isCheckpointNote) {
		return Event{}, ErrClosed
	}
	if l.failed != nil {
		return Event{}, fmt.Errorf("%w: %w", ErrLedgerFailed, l.failed)
	}
	// The limit counts every event after the last checkpoint, notes included:
	// Open counts them all, so a tail of notes beyond the limit would leave a
	// ledger that Open refuses. An ordinary event at the limit signs a
	// checkpoint first. A note at the limit is refused instead of signing one:
	// a note is written by an OnCheckpoint callback, and a note that caused a
	// checkpoint would call the callback again, so with a small limit the
	// callbacks would feed each other forever.
	if limit := l.cfg.MaxUnanchored; limit > 0 && l.seq-l.cpSeq >= limit {
		if isCheckpointNote {
			return Event{}, fmt.Errorf("%w: %d events already follow the newest checkpoint", ErrCheckpointOverdue, l.seq-l.cpSeq)
		}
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
	if !isCheckpointNote {
		if l.realTail == 0 {
			l.sinceNS = l.cfg.Clock.Now().UnixNano() // the first event without a checkpoint
		}
		l.realTail++
	}
	l.seq, l.hash = sealed.Integrity.Seq, sealed.Integrity.Hash
	if !isCheckpointNote && l.checkpointDue() {
		if _, err := l.checkpointLocked(ctx); err != nil {
			l.cpErr = err
		}
	}
	return sealed, nil
}

// refusesAppends reports whether Close has begun and refuses this event:
// everything once its final round starts, and all but checkpoint notes before.
func (l *Ledger) refusesAppends(isNote bool) bool {
	return l.closed || l.closing == 2 || (l.closing == 1 && !isNote)
}

// checkpointDue reports whether the cadence or the timer calls for a checkpoint.
func (l *Ledger) checkpointDue() bool {
	if l.realTail == 0 {
		return false // nothing, or only notes about checkpoints, since the last one
	}
	if every := l.cfg.CheckpointEvery; every > 0 && l.seq-l.cpSeq >= every {
		return true
	}
	if iv := l.cfg.CheckpointInterval; iv > 0 && l.cfg.Clock.Now().UnixNano()-l.sinceNS >= int64(iv) {
		return true
	}
	return false
}

// Tick signs a checkpoint if events are waiting for one and the checkpoint
// interval has passed. Run calls it on a timer; services without a goroutine
// to spare can call it from their own scheduler.
func (l *Ledger) Tick(ctx context.Context) error {
	l.mu.Lock()
	var err error
	if !l.closed && l.closing == 0 && l.failed == nil && l.checkpointDue() {
		_, err = l.checkpointLocked(ctx)
	}
	l.queuePending()
	l.mu.Unlock()
	l.deliver()
	return err
}

// Run calls Tick every half interval of Clock time until ctx ends, so events written just
// before a quiet period are still signed. It returns ctx's error. Errors from
// signing are kept for CheckpointErr and retried at the next tick.
func (l *Ledger) Run(ctx context.Context) error {
	iv := l.cfg.CheckpointInterval
	if iv <= 0 {
		<-ctx.Done()
		return ctx.Err()
	}
	ticks, stop := newTicker(l.cfg.Clock, max(iv/2, time.Millisecond))
	defer stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticks:
			if err := l.Tick(ctx); err != nil {
				l.mu.Lock()
				l.cpErr = err
				l.mu.Unlock()
			}
		}
	}
}

// Checkpoint signs and stores a checkpoint at the current tip. If the tip is
// already checkpointed it returns that checkpoint again.
func (l *Ledger) Checkpoint(ctx context.Context) (Checkpoint, error) {
	c, err := l.checkpointUnderLock(ctx)
	l.deliver()
	return c, err
}

func (l *Ledger) checkpointUnderLock(ctx context.Context) (Checkpoint, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.closing != 0 {
		return Checkpoint{}, ErrClosed
	}
	if l.failed != nil {
		return Checkpoint{}, fmt.Errorf("%w: %w", ErrLedgerFailed, l.failed)
	}
	c, err := l.checkpointLocked(ctx)
	l.queuePending()
	return c, err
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
	l.realTail = 0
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

// Close signs a checkpoint over any events that have none, delivers the
// checkpoint callbacks, and closes the store. After Close, Append returns
// ErrClosed. Close is safe to call more than once.
//
// Close works in two rounds so that no stored event is left unsigned. From
// the moment it starts, Append refuses everything except audit.checkpoint
// notes, so the tail it signs cannot grow behind its back, and the notes
// that callbacks write about the checkpoint are signed in a second round.
// The callbacks of that second checkpoint can no longer Append (they get
// ErrClosed): the last checkpoint of a ledger has no note about it.
func (l *Ledger) Close() error {
	l.mu.Lock()
	if l.closed || l.closing != 0 {
		l.mu.Unlock()
		return nil
	}
	var errs []error
	for round := 1; round <= 2; round++ {
		l.closing = round
		if l.failed == nil && l.seq > l.cpSeq {
			if _, err := l.checkpointLocked(context.Background()); err != nil {
				errs = append(errs, err)
			}
		}
		l.queuePending()
		l.mu.Unlock()
		l.deliver() // in round 1 callbacks may still append their notes
		l.mu.Lock()
	}
	defer l.mu.Unlock()
	l.closed = true
	return errors.Join(append(errs, l.cfg.Store.Close())...)
}
