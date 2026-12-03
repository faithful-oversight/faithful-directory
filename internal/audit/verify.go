// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"time"
)

// GenesisPrevHash is the prev_hash of the first event of a ledger: 64 zeros.
var GenesisPrevHash = strings.Repeat("0", 64)

// FailureKind classifies a verification failure.
type FailureKind string

// Failure kinds. They are stable strings so tools and tests can match them.
const (
	FailBadStructure           FailureKind = "bad_structure"
	FailSeqGap                 FailureKind = "seq_gap"
	FailSeqDuplicate           FailureKind = "seq_duplicate"
	FailSeqOrder               FailureKind = "seq_order"
	FailPrevHash               FailureKind = "prev_hash_mismatch"
	FailHash                   FailureKind = "hash_mismatch"
	FailPseudonymKeyRequired   FailureKind = "pseudonym_key_required"
	FailPseudonymization       FailureKind = "pseudonymization_inconsistent"
	FailCheckpointRef          FailureKind = "checkpoint_reference"
	FailCheckpointStructure    FailureKind = "checkpoint_bad_structure"
	FailCheckpointUnknownKey   FailureKind = "checkpoint_unknown_key"
	FailCheckpointSignature    FailureKind = "checkpoint_bad_signature"
	FailCheckpointKeyRetired   FailureKind = "checkpoint_key_retired"
	FailCheckpointOrder        FailureKind = "checkpoint_order"
	FailCheckpointChain        FailureKind = "checkpoint_chain"
	FailCheckpointBeyondEnd    FailureKind = "checkpoint_beyond_end"
	FailCheckpointHash         FailureKind = "checkpoint_hash_mismatch"
	FailCheckpointUnknownEvent FailureKind = "checkpoint_unknown_event"
	FailUnknownEventKey        FailureKind = "event_unknown_key"
	FailUnanchored             FailureKind = "unanchored_tail"
	FailCheckpointTooOld       FailureKind = "checkpoint_too_old"
	FailHeadMissing            FailureKind = "trusted_head_missing"
	FailHeadMismatch           FailureKind = "trusted_head_mismatch"
)

// VerifyFailure pinpoints the first problem found.
type VerifyFailure struct {
	Kind FailureKind
	// EventIndex is the zero-based position in the event input, or -1.
	EventIndex int
	// CheckpointIndex is the zero-based position in the checkpoint input, or -1.
	CheckpointIndex int
	// Seq is the sequence number involved, when known.
	Seq uint64
	// EventID identifies the event, when known.
	EventID string
	// Field is the JSON path of the offending field, when known.
	Field string
	// Detail says what was expected versus found, without secret values.
	Detail string
}

// String describes the failure on one line: its kind, where it was found and
// what was expected. It deliberately is not an error: a verification failure
// is a result, and Verify reports it in VerifyResult.Failure.
func (f *VerifyFailure) String() string {
	var loc []string
	if f.EventIndex >= 0 {
		loc = append(loc, fmt.Sprintf("event #%d", f.EventIndex))
	}
	if f.CheckpointIndex >= 0 {
		loc = append(loc, fmt.Sprintf("checkpoint #%d", f.CheckpointIndex))
	}
	if f.Seq > 0 {
		loc = append(loc, fmt.Sprintf("seq %d", f.Seq))
	}
	if f.EventID != "" {
		loc = append(loc, "event_id "+f.EventID)
	}
	if f.Field != "" {
		loc = append(loc, "field "+f.Field)
	}
	return fmt.Sprintf("%s at %s: %s", f.Kind, strings.Join(loc, ", "), f.Detail)
}

// Anchor names a trusted point from which verification starts, for ledgers
// that were rotated or archived in parts. The first event verified must have
// sequence Seq+1 and prev_hash Hash.
type Anchor struct {
	Seq  uint64
	Hash string
}

// TrustedHead names an event the verifier must find: the ledger tip as an outside
// party (a SIEM copy of an audit.checkpoint event, a printed record, another
// host) last saw it.
type TrustedHead struct {
	Seq  uint64
	Hash string
}

// KeyBound limits when a retired key may have signed a checkpoint. A bound
// with both fields zero limits nothing. When both are set, a checkpoint must
// satisfy both.
//
// LastSeq is the stronger limit: the signed checkpoint chooses its own time,
// so a thief of a retired key can write any time that does not precede the
// previous checkpoint, but cannot write a sequence number the ledger has not
// reached when the key was retired. Set LastSeq to the sequence of the last
// checkpoint the key signed (the one before the first checkpoint of its
// successor), and NotAfter to the time of the rotation.
type KeyBound struct {
	// LastSeq is the highest checkpoint sequence number the key may sign.
	// Zero means no limit.
	LastSeq uint64
	// NotAfter is the latest checkpoint time the key may sign, inclusive.
	// The zero time means no limit.
	NotAfter time.Time
}

// IsZero reports whether b limits nothing.
func (b KeyBound) IsZero() bool { return b.LastSeq == 0 && b.NotAfter.IsZero() }

// VerifyOptions configures verification.
//
// By default verification is strict about the tail: a chain with events that
// no signed checkpoint covers (including a chain with no checkpoints at all)
// FAILS, because without a signature or an outside anchor nobody can tell an
// intact tail from a rewritten or truncated one. Operators relax this
// explicitly with AllowUnanchored.
type VerifyOptions struct {
	// PublicKeys maps key IDs to Ed25519 verification keys. Checkpoints and
	// events must name a key listed here (or covered by SingleKey).
	PublicKeys map[string]ed25519.PublicKey
	// KeyBounds limits when the keys it names may have signed checkpoints, by
	// key ID. A checkpoint signed by a bounded key beyond its bound fails with
	// checkpoint_key_retired. A key with no entry is not bounded (unless
	// CurrentKeyID says it is retired).
	KeyBounds map[string]KeyBound
	// CurrentKeyID names the key that signs checkpoints now. When set, a key
	// that is not this one and has no entry in KeyBounds is retired by
	// implication: it may not sign a checkpoint that follows the first one the
	// current key signed. Rotation is one way, so no honest ledger breaks this
	// rule. Ledger.Open sets it to its signer's key ID; a stand-alone verifier
	// has no notion of "now" and leaves it empty.
	CurrentKeyID string
	// SingleKey is one bare key whose ID the operator did not name. It is
	// trusted for exactly one key ID: SingleKeyID when set, otherwise the key
	// ID of the first checkpoint (or, with no checkpoints, of the first
	// event). Every checkpoint and event must carry that same key ID, so a
	// record that names some other key is refused (event_unknown_key).
	SingleKey ed25519.PublicKey
	// SingleKeyID names the key given as SingleKey. Optional; see SingleKey.
	SingleKeyID string
	// AllowUnanchored is the number of newest events that may lie beyond the
	// last checkpoint (or the anchor). The zero value allows none.
	AllowUnanchored uint64
	// MinCheckpointSeq fails verification unless a checkpoint covers at least
	// this sequence number. It defeats truncation back to an older checkpoint
	// when the operator knows how far the ledger had got.
	MinCheckpointSeq uint64
	// ExpectHead fails verification unless the ledger holds an event with
	// exactly this sequence number and hash. It is the check against a copy
	// held off the ledger host.
	ExpectHead *TrustedHead
	// Pseudonymizer is needed only to verify full-form events that declare
	// personal data. Pseudonymized copies verify without it.
	Pseudonymizer *Pseudonymizer
	// Anchor starts verification mid-chain. Nil means from genesis.
	Anchor *Anchor
}

// VerifyResult is the outcome of Verify.
type VerifyResult struct {
	// OK is true only if every check passed.
	OK bool
	// Events and Checkpoints count what was examined.
	Events      int
	Checkpoints int
	// FirstSeq, LastSeq and LastHash describe the verified chain.
	FirstSeq uint64
	LastSeq  uint64
	LastHash string
	// LastCheckpointSeq is the highest checkpointed sequence (0 if none).
	LastCheckpointSeq uint64
	// UnanchoredEvents counts events after the last checkpoint. They are chained
	// but not yet covered by a signature.
	UnanchoredEvents uint64
	// Failure is the first problem, nil when OK.
	Failure *VerifyFailure
}

// Verifier checks a chain incrementally, so large ledgers need not be held
// in memory. Feed events in stored order with Event, then call Finish.
// After a failure every later call returns the same failure.
type Verifier struct {
	opts VerifyOptions
	cps  []Checkpoint

	cpFailure *VerifyFailure // static checkpoint problem, reported after events
	sorted    bool           // checkpoints strictly increasing by seq
	cpIdx     int            // next checkpoint (by seq order) not yet passed
	lastCPID  string         // newest checkpoint with Seq < current event Seq
	hashAt    map[uint64]string
	needSeq   map[uint64]struct{}

	count    int
	nextSeq  uint64
	prevHash string
	first    uint64
	last     uint64
	failure  *VerifyFailure

	singleID string // the key ID SingleKey stands for, once known

	currentSigned bool // the current key has signed a checkpoint seen so far
}

// NewVerifier prepares a verifier. Checkpoints are examined statically here
// (signatures, ordering, links) but their failures are reported only after
// the event chain has been checked, so the chain failure with the lowest
// position wins.
func NewVerifier(opts VerifyOptions, checkpoints []Checkpoint) *Verifier {
	v := &Verifier{
		opts: opts, cps: checkpoints, hashAt: map[uint64]string{}, needSeq: map[uint64]struct{}{},
		nextSeq: 1, prevHash: GenesisPrevHash, sorted: true, singleID: opts.SingleKeyID,
	}
	if opts.Anchor != nil {
		v.nextSeq = opts.Anchor.Seq + 1
		v.prevHash = opts.Anchor.Hash
	}
	v.cpFailure = v.checkCheckpoints()
	for _, c := range checkpoints {
		v.needSeq[c.Seq] = struct{}{}
	}
	if opts.ExpectHead != nil {
		v.needSeq[opts.ExpectHead.Seq] = struct{}{}
	}
	return v
}

func (v *Verifier) checkCheckpoints() *VerifyFailure {
	var prev *Checkpoint
	seen := map[string]bool{}
	for i := range v.cps {
		c := v.cps[i]
		fail := func(kind FailureKind, field, detail string) *VerifyFailure {
			return &VerifyFailure{Kind: kind, EventIndex: -1, CheckpointIndex: i, Seq: c.Seq, Field: field, Detail: detail}
		}
		if f := v.checkOneCheckpoint(c, seen[c.CheckpointID], fail); f != nil {
			return f
		}
		seen[c.CheckpointID] = true
		if prev != nil {
			if f := v.checkCheckpointLink(*prev, c, fail); f != nil {
				return f
			}
		} else if c.PrevCheckpointID != "" && v.opts.Anchor == nil {
			return fail(FailCheckpointChain, "prev_checkpoint_id", "first checkpoint names a predecessor that was not supplied")
		}
		prev = &v.cps[i]
	}
	return nil
}

type failFunc func(kind FailureKind, field, detail string) *VerifyFailure

// checkOneCheckpoint checks a checkpoint's own shape and signature.
func (v *Verifier) checkOneCheckpoint(c Checkpoint, duplicate bool, fail failFunc) *VerifyFailure {
	switch {
	case c.Schema != SchemaCheckpointV1:
		return fail(FailCheckpointStructure, "schema", "unexpected schema")
	case !ValidUUIDv7(c.CheckpointID) || duplicate:
		return fail(FailCheckpointStructure, "checkpoint_id", "must be a unique UUIDv7")
	case c.Seq == 0:
		return fail(FailCheckpointStructure, "seq", "must be at least 1")
	case !hex64Re.MatchString(c.Hash):
		return fail(FailCheckpointStructure, "hash", "must be 64 lower-case hex digits")
	case c.Time.IsZero() || !isUTC(c.Time):
		return fail(FailCheckpointStructure, "time", "required, UTC")
	}
	pub, ok := v.key(c.KeyID)
	if !ok {
		return fail(FailCheckpointUnknownKey, "key_id", "no public key supplied for this key id")
	}
	if err := c.VerifySignature(pub); err != nil {
		return fail(FailCheckpointSignature, "signature", err.Error())
	}
	return v.checkKeyWindow(c, fail)
}

// checkKeyWindow refuses a checkpoint whose (validly signed) key was retired
// before it: past its explicit bound, or, with no bound, after the current
// key's first checkpoint.
func (v *Verifier) checkKeyWindow(c Checkpoint, fail failFunc) *VerifyFailure {
	if b, ok := v.opts.KeyBounds[c.KeyID]; ok {
		if b.LastSeq > 0 && c.Seq > b.LastSeq {
			return fail(FailCheckpointKeyRetired, "key_id", fmt.Sprintf("this key was retired after checkpoint seq %d and signed one at seq %d", b.LastSeq, c.Seq))
		}
		if !b.NotAfter.IsZero() && c.Time.After(b.NotAfter) {
			return fail(FailCheckpointKeyRetired, "time", fmt.Sprintf("this key was retired at %s and signed a checkpoint dated %s", b.NotAfter.UTC().Format(time.RFC3339), c.Time.UTC().Format(time.RFC3339)))
		}
		return nil
	}
	cur := v.opts.CurrentKeyID
	switch {
	case cur == "":
	case c.KeyID == cur:
		v.currentSigned = true
	case v.currentSigned:
		return fail(FailCheckpointKeyRetired, "key_id", "a retired key signed a checkpoint after the current key had signed one")
	}
	return nil
}

// key returns the trusted public key for a key ID.
func (v *Verifier) key(id string) (ed25519.PublicKey, bool) {
	if k, ok := v.opts.PublicKeys[id]; ok {
		return k, true
	}
	if v.opts.SingleKey != nil {
		if v.singleID == "" {
			v.singleID = id // the first record seen names the key
		}
		if id == v.singleID {
			return v.opts.SingleKey, true
		}
	}
	return nil, false
}

// checkCheckpointLink checks that c follows prev: higher seq, no earlier
// time, and a prev_checkpoint_id naming prev.
func (v *Verifier) checkCheckpointLink(prev, c Checkpoint, fail failFunc) *VerifyFailure {
	switch {
	case c.Seq <= prev.Seq:
		v.sorted = false
		return fail(FailCheckpointOrder, "seq", "checkpoint sequence numbers must strictly increase")
	case c.Time.Before(prev.Time):
		return fail(FailCheckpointOrder, "time", "checkpoint times must not go backwards")
	case c.PrevCheckpointID != prev.CheckpointID:
		return fail(FailCheckpointChain, "prev_checkpoint_id", "does not name the preceding checkpoint")
	}
	return nil
}

// Event checks the next event in stored order and returns the first failure
// seen so far, or nil.
func (v *Verifier) Event(e Event) *VerifyFailure {
	if v.failure != nil {
		return v.failure
	}
	idx := v.count
	v.count++
	fail := func(kind FailureKind, field, detail string) *VerifyFailure {
		v.failure = &VerifyFailure{Kind: kind, EventIndex: idx, CheckpointIndex: -1, Seq: e.Integrity.Seq, EventID: e.EventID, Field: field, Detail: detail}
		return v.failure
	}
	in := e.Integrity
	if f := checkEventShape(e, fail); f != nil {
		return f
	}
	if f := v.checkLink(in, fail); f != nil {
		return f
	}
	if _, ok := v.key(in.KeyID); !ok {
		return fail(FailUnknownEventKey, "integrity.key_id", "names a key that is not among the trusted keys")
	}
	info, f := v.checkContent(e, fail)
	if f != nil {
		return f
	}
	if e.Privacy.Pseudonymized != info.derivedPseudonymized() {
		return fail(FailPseudonymization, "privacy.pseudonymized", "flag disagrees with the personal data in the event")
	}
	if f := v.checkCheckpointRef(e, fail); f != nil {
		return f
	}
	if _, need := v.needSeq[in.Seq]; need {
		v.hashAt[in.Seq] = in.Hash
	}
	if v.count == 1 {
		v.first = in.Seq
	}
	v.last, v.nextSeq, v.prevHash = in.Seq, in.Seq+1, in.Hash
	return nil
}

// checkEventShape checks the fields every later check relies on.
func checkEventShape(e Event, fail failFunc) *VerifyFailure {
	in := e.Integrity
	switch {
	case e.Schema != SchemaV1:
		return fail(FailBadStructure, "schema", "unexpected schema")
	case in.Seq == 0:
		return fail(FailBadStructure, "integrity.seq", "must be at least 1")
	case !hex64Re.MatchString(in.PrevHash):
		return fail(FailBadStructure, "integrity.prev_hash", "must be 64 lower-case hex digits")
	case !hex64Re.MatchString(in.Hash):
		return fail(FailBadStructure, "integrity.hash", "must be 64 lower-case hex digits")
	}
	return nil
}

// checkLink checks that the event is the next one in the chain: the expected
// sequence number and a prev_hash equal to the preceding event's hash.
func (v *Verifier) checkLink(in Integrity, fail failFunc) *VerifyFailure {
	if in.Seq != v.nextSeq {
		switch {
		case v.count > 1 && in.Seq == v.last:
			return fail(FailSeqDuplicate, "integrity.seq", fmt.Sprintf("seq %d appears twice", in.Seq))
		case in.Seq < v.nextSeq:
			return fail(FailSeqOrder, "integrity.seq", fmt.Sprintf("expected seq %d, found %d (reordered or replayed)", v.nextSeq, in.Seq))
		default:
			return fail(FailSeqGap, "integrity.seq", fmt.Sprintf("expected seq %d, found %d (events missing)", v.nextSeq, in.Seq))
		}
	}
	if in.PrevHash != v.prevHash {
		return fail(FailPrevHash, "integrity.prev_hash", "does not equal the hash of the preceding event")
	}
	return nil
}

// checkContent recomputes the event hash and compares it with the recorded one.
func (v *Verifier) checkContent(e Event, fail failFunc) (formInfo, *VerifyFailure) {
	hash, info, err := computeHash(e, v.opts.Pseudonymizer)
	if err != nil {
		if errors.Is(err, ErrPseudonymKeyRequired) {
			return info, fail(FailPseudonymKeyRequired, "privacy.personal_data", "a pseudonymization key is needed to verify this full-form event")
		}
		return info, fail(FailBadStructure, "", "event cannot be canonicalized: "+firstLine(err))
	}
	if hash != e.Integrity.Hash {
		return info, fail(FailHash, "integrity.hash", "recomputed hash differs from the recorded hash (event content changed)")
	}
	return info, nil
}

// checkCheckpointRef enforces that integrity.checkpoint_id names the newest
// checkpoint that existed before this event: the one with the highest seq
// below this event's seq.
func (v *Verifier) checkCheckpointRef(e Event, fail failFunc) *VerifyFailure {
	if !v.sorted || v.cpFailure != nil {
		return nil // reported through the checkpoint failure instead
	}
	for v.cpIdx < len(v.cps) && v.cps[v.cpIdx].Seq < e.Integrity.Seq {
		v.lastCPID = v.cps[v.cpIdx].CheckpointID
		v.cpIdx++
	}
	if e.Integrity.CheckpointID == v.lastCPID {
		return nil
	}
	if v.lastCPID == "" && v.opts.Anchor != nil {
		return nil // the referenced checkpoint predates the supplied range
	}
	return fail(FailCheckpointRef, "integrity.checkpoint_id", "does not name the newest earlier checkpoint (checkpoint missing, added or altered)")
}

// Finish completes verification and returns the result.
func (v *Verifier) Finish() VerifyResult {
	res := VerifyResult{Events: v.count, Checkpoints: len(v.cps), FirstSeq: v.first, LastSeq: v.last, LastHash: v.prevHash}
	if v.last == 0 {
		res.LastHash = ""
		if v.opts.Anchor != nil {
			res.LastHash = v.opts.Anchor.Hash
		}
	}
	if v.failure != nil {
		res.Failure = v.failure
		return res
	}
	if v.cpFailure != nil {
		res.Failure = v.cpFailure
		return res
	}
	for i, c := range v.cps {
		fail := func(kind FailureKind, detail string) VerifyResult {
			res.Failure = &VerifyFailure{Kind: kind, EventIndex: -1, CheckpointIndex: i, Seq: c.Seq, Field: "seq", Detail: detail}
			return res
		}
		if c.Seq > v.last {
			return fail(FailCheckpointBeyondEnd, "checkpoint covers an event that is not in the ledger (events removed from the end)")
		}
		h, ok := v.hashAt[c.Seq]
		if !ok {
			return fail(FailCheckpointUnknownEvent, "checkpoint covers an event outside the verified range")
		}
		if h != c.Hash {
			res.Failure = &VerifyFailure{Kind: FailCheckpointHash, EventIndex: -1, CheckpointIndex: i, Seq: c.Seq, Field: "hash", Detail: "checkpoint hash differs from the event hash at that sequence"}
			return res
		}
		res.LastCheckpointSeq = c.Seq
	}
	if v.last > v.anchorBase(res.LastCheckpointSeq) {
		res.UnanchoredEvents = v.last - v.anchorBase(res.LastCheckpointSeq)
	}
	if f := v.checkPolicy(res); f != nil {
		res.Failure = f
		return res
	}
	res.OK = true
	return res
}

// anchorBase is the highest sequence number something outside the chain vouches
// for: the newest checkpoint, the anchor the caller started from, or a trusted
// head that the ledger holds (which anchors the chain as a signature would).
func (v *Verifier) anchorBase(lastCheckpoint uint64) uint64 {
	base := lastCheckpoint
	if v.opts.Anchor != nil && v.opts.Anchor.Seq > base {
		base = v.opts.Anchor.Seq
	}
	if h := v.opts.ExpectHead; h != nil && v.hashAt[h.Seq] == h.Hash && h.Seq > base {
		base = h.Seq
	}
	return base
}

// checkPolicy applies the operator's anchoring requirements to a chain whose
// cryptographic checks have all passed.
func (v *Verifier) checkPolicy(res VerifyResult) *VerifyFailure {
	fail := func(kind FailureKind, seq uint64, field, detail string) *VerifyFailure {
		return &VerifyFailure{Kind: kind, EventIndex: -1, CheckpointIndex: -1, Seq: seq, Field: field, Detail: detail}
	}
	if h := v.opts.ExpectHead; h != nil {
		got, ok := v.hashAt[h.Seq]
		switch {
		case !ok:
			return fail(FailHeadMissing, h.Seq, "head", "the trusted head is not in the ledger (events removed from the end, or the head is outside the verified range)")
		case got != h.Hash:
			return fail(FailHeadMismatch, h.Seq, "head", "the ledger holds a different event at the trusted head's sequence number (the ledger was rewritten)")
		}
	}
	if need := v.opts.MinCheckpointSeq; res.LastCheckpointSeq < need {
		return fail(FailCheckpointTooOld, res.LastCheckpointSeq, "checkpoint",
			fmt.Sprintf("the newest checkpoint covers seq %d but at least seq %d is required (the ledger may have been truncated)", res.LastCheckpointSeq, need))
	}
	if res.UnanchoredEvents > v.opts.AllowUnanchored {
		return fail(FailUnanchored, res.LastSeq, "checkpoint",
			fmt.Sprintf("%d events lie beyond the newest signed checkpoint or verified head (seq %d) and only %d are allowed: without a signature or an outside anchor a rewritten or truncated tail cannot be detected; provide the checkpoints, a head that reaches the tip, or allow the tail explicitly",
				res.UnanchoredEvents, res.LastCheckpointSeq, v.opts.AllowUnanchored))
	}
	return nil
}

func firstLine(err error) string {
	s := err.Error()
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

// Verify checks a whole chain held in memory: sequence continuity (no gaps,
// duplicates or reordering), prev_hash links, event hashes, the pseudonymization
// flag, and every checkpoint's signature, ordering, links and hash. It reports
// the first failure with its position. The error is non-nil only if ctx ends.
func Verify(ctx context.Context, events []Event, checkpoints []Checkpoint, opts VerifyOptions) (VerifyResult, error) {
	v := NewVerifier(opts, checkpoints)
	for i := range events {
		if i%256 == 0 {
			if err := ctx.Err(); err != nil {
				return VerifyResult{}, err
			}
		}
		if v.Event(events[i]) != nil {
			break
		}
	}
	return v.Finish(), nil
}
