// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/faithful-oversight/faithful-directory/internal/audit"
)

var (
	hash64  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	keyIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// inputError marks a problem with a file the user named. It maps to ExitInput.
type inputError struct {
	what string
	err  error
}

func (e *inputError) Error() string { return e.what + ": " + e.err.Error() }
func (e *inputError) Unwrap() error { return e.err }

func inputErr(what string, err error) error { return &inputError{what: what, err: err} }

func runVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	a, code, ok := parseVerifyArgs(args, stderr)
	if !ok {
		return code
	}
	res, stats, err := verifyFiles(ctx, a)
	if err != nil {
		var ie *inputError
		switch {
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			say(stderr, "interrupted: the ledger was NOT verified\n")
		case errors.As(err, &ie):
			say(stderr, "input error: %v\nThe ledger was NOT verified.\n", err)
		default:
			say(stderr, "internal error: %v\nThe ledger was NOT verified.\n", err)
			return ExitInternal
		}
		return ExitInput
	}
	return report(stdout, a, res, stats)
}

// runStats are counts the audit package does not keep.
type runStats struct {
	pseudonymized int
}

// verifyFiles reads the inputs and runs the streaming verifier.
func verifyFiles(ctx context.Context, a verifyArgs) (audit.VerifyResult, runStats, error) {
	var stats runStats
	cps, err := readCheckpoints(a.checkpoints)
	if err != nil {
		return audit.VerifyResult{}, stats, err
	}
	opts, err := keyedOptions(a)
	if err != nil {
		return audit.VerifyResult{}, stats, err
	}

	f, err := os.Open(a.events) // #nosec G304 -- the operator names the file to verify
	if err != nil {
		return audit.VerifyResult{}, stats, inputErr("events file", err)
	}
	defer func() { _ = f.Close() }()

	v := audit.NewVerifier(opts, cps)
	n := 0
	err = audit.ScanEventsJSONL(f, func(e audit.Event) error {
		if n%256 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		n++
		if e.Privacy.Pseudonymized {
			stats.pseudonymized++
		}
		if v.Event(e) != nil {
			return errStop
		}
		return nil
	})
	switch {
	case errors.Is(err, errStop):
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return audit.VerifyResult{}, stats, err
	case err != nil:
		return audit.VerifyResult{}, stats, inputErr("events file", err)
	}
	if n == 0 && opts.Anchor == nil && len(cps) == 0 {
		return audit.VerifyResult{}, stats, inputErr("events file", errors.New("contains no events, so there is nothing to verify"))
	}
	return v.Finish(), stats, nil
}

// keyedOptions reads the public keys and builds the verifier options.
func keyedOptions(a verifyArgs) (audit.VerifyOptions, error) {
	keys, bounds, single, err := loadPublicKeys(a.pubkey)
	if err != nil {
		return audit.VerifyOptions{}, err
	}
	opts, err := verifyOptions(a, keys)
	if err != nil {
		return opts, err
	}
	opts.KeyBounds = bounds
	opts.SingleKey = single
	err = applyKeyID(&opts, a.keyID, single != nil)
	return opts, err
}

// applyKeyID sets the key id a bare PEM key stands for.
func applyKeyID(opts *audit.VerifyOptions, keyID string, pemKey bool) error {
	if keyID == "" {
		return nil
	}
	if !pemKey {
		return inputErr("--key-id", errors.New("applies only to a PEM public key; a key list already names its key ids"))
	}
	if !keyIDRe.MatchString(keyID) {
		return inputErr("--key-id", errors.New("must match [A-Za-z0-9._-]{1,64}"))
	}
	opts.SingleKeyID = keyID
	return nil
}

var errStop = errors.New("stop at first failure")

// verifyOptions adds the optional pseudonymization key and anchor to the keys.
func verifyOptions(a verifyArgs, keys map[string]ed25519.PublicKey) (audit.VerifyOptions, error) {
	opts := audit.VerifyOptions{PublicKeys: keys, AllowUnanchored: a.allowUnanchored, MinCheckpointSeq: a.minCheckpointSeq}
	if a.expectHead != "" {
		seq, hash, ok := strings.Cut(a.expectHead, ":")
		n, perr := strconv.ParseUint(seq, 10, 64)
		if !ok || perr != nil || n == 0 || !hash64.MatchString(hash) {
			return opts, inputErr("--expect-head", errors.New("must be SEQ:HASH, with a sequence number of at least 1 and 64 lower-case hex digits"))
		}
		opts.ExpectHead = &audit.TrustedHead{Seq: n, Hash: hash}
	}
	if a.pseudonymKey != "" {
		p, err := loadPseudonymizer(a.pseudonymKey, a.pseudonymID)
		if err != nil {
			return opts, err
		}
		opts.Pseudonymizer = p
	}
	if a.anchorSeqSet {
		if !hash64.MatchString(a.anchorHash) {
			return opts, inputErr("--anchor-hash", errors.New("must be 64 lower-case hex digits"))
		}
		opts.Anchor = &audit.Anchor{Seq: a.anchorSeq, Hash: a.anchorHash}
	}
	return opts, nil
}

func readCheckpoints(path string) ([]audit.Checkpoint, error) {
	f, err := os.Open(path) // #nosec G304 -- the operator names the file to verify
	if err != nil {
		return nil, inputErr("checkpoints file", err)
	}
	defer func() { _ = f.Close() }()
	cps, err := audit.ReadCheckpointsJSONL(f)
	if err != nil {
		return nil, inputErr("checkpoints file", err)
	}
	return cps, nil
}

// loadPublicKeys reads --pubkey. A PEM public key is returned as the single
// key, trusted for one key id (--key-id, or the first checkpoint's) and with
// no bound: it stands for the one key that must sign everything. A key list
// names each id explicitly and may bound a retired key.
func loadPublicKeys(path string) (keys map[string]ed25519.PublicKey, bounds map[string]audit.KeyBound, single ed25519.PublicKey, err error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the operator names the key file
	if err != nil {
		return nil, nil, nil, inputErr("public key file", err)
	}
	if strings.Contains(string(data), "-----BEGIN") {
		key, err := parsePEMKey(data)
		if err != nil {
			return nil, nil, nil, inputErr("public key file", err)
		}
		return nil, nil, key, nil
	}
	keys, bounds, err = parseKeyList(string(data))
	if err != nil {
		return nil, nil, nil, inputErr("public key file", err)
	}
	return keys, bounds, nil, nil
}

func parsePEMKey(data []byte) (ed25519.PublicKey, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("expected a PEM block of type PUBLIC KEY")
	}
	if next, _ := pem.Decode(rest); next != nil {
		return nil, errors.New("more than one PEM block; use a '<key_id> <key>' list to name several keys")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing PKIX public key: %w", err)
	}
	key, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("the key is not an Ed25519 public key")
	}
	return key, nil
}

// parseKeyList reads lines of "<key_id> <key> [last-seq=N] [not-after=TIME]",
// where key is 32 raw bytes in hex or base64. The optional fields bound a
// retired key: it may sign no checkpoint with a sequence number above N, and
// none dated after TIME (RFC 3339). Blank lines and lines starting with # are
// ignored. A key with neither field is unbounded.
func parseKeyList(text string) (map[string]ed25519.PublicKey, map[string]audit.KeyBound, error) {
	keys := map[string]ed25519.PublicKey{}
	bounds := map[string]audit.KeyBound{}
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || len(fields) > 4 {
			return nil, nil, fmt.Errorf("line %d: want '<key_id> <key> [last-seq=N] [not-after=TIME]'", i+1)
		}
		raw, err := decodeKeyBytes(fields[1])
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, nil, fmt.Errorf("line %d: key must be %d bytes in hex or base64", i+1, ed25519.PublicKeySize)
		}
		if _, dup := keys[fields[0]]; dup {
			return nil, nil, fmt.Errorf("line %d: key id %q appears twice", i+1, fields[0])
		}
		b, err := parseKeyBound(fields[2:])
		if err != nil {
			return nil, nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		keys[fields[0]] = ed25519.PublicKey(raw)
		if !b.IsZero() {
			bounds[fields[0]] = b
		}
	}
	if len(keys) == 0 {
		return nil, nil, errors.New("no keys found")
	}
	return keys, bounds, nil
}

// parseKeyBound reads the optional last-seq=N and not-after=TIME fields of a
// key list line. Each may appear once.
func parseKeyBound(opts []string) (audit.KeyBound, error) {
	var b audit.KeyBound
	var haveSeq, haveTime bool
	for _, o := range opts {
		name, val, _ := strings.Cut(o, "=")
		switch {
		case name == "last-seq" && !haveSeq:
			n, err := strconv.ParseUint(val, 10, 64)
			if err != nil || n == 0 {
				return b, errors.New("last-seq must be a whole number of at least 1")
			}
			b.LastSeq, haveSeq = n, true
		case name == "not-after" && !haveTime:
			t, err := time.Parse(time.RFC3339, val)
			if err != nil || t.IsZero() {
				return b, errors.New("not-after must be an RFC 3339 time such as 2026-12-31T00:00:00Z")
			}
			b.NotAfter, haveTime = t.UTC(), true
		default:
			return b, fmt.Errorf("unknown or repeated option %q (use last-seq=N and not-after=TIME, each once)", name)
		}
	}
	return b, nil
}

// decodeKeyBytes accepts hex, or standard or URL-safe base64 with or without padding.
func decodeKeyBytes(s string) ([]byte, error) {
	if raw, err := hex.DecodeString(s); err == nil {
		return raw, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := enc.DecodeString(s); err == nil {
			return raw, nil
		}
	}
	return nil, errors.New("not hex or base64")
}

func loadPseudonymizer(path, id string) (*audit.Pseudonymizer, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the operator names the key file
	if err != nil {
		return nil, inputErr("pseudonymization key file", err)
	}
	raw, err := decodeKeyBytes(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, inputErr("pseudonymization key file", errors.New("the key must be written as hex or base64 text"))
	}
	p, err := audit.NewPseudonymizer(id, raw)
	if err != nil {
		return nil, inputErr("pseudonymization key", err)
	}
	return p, nil
}

const mismatchHint = "the ledger does not match the head or checkpoint you expected: it may have been truncated or rewritten"

// failureHints tell the operator what to do about the failures that have a usual remedy.
var failureHints = map[audit.FailureKind]string{
	audit.FailUnanchored:           "supply the complete checkpoints file; if a short unsigned tail is expected (events written since the last checkpoint), allow it with --allow-unanchored N",
	audit.FailHeadMissing:          mismatchHint,
	audit.FailHeadMismatch:         mismatchHint,
	audit.FailCheckpointTooOld:     mismatchHint,
	audit.FailCheckpointKeyRetired: "a key that was retired signed a checkpoint it should not have: the checkpoints were written by someone holding that old key, or the last-seq or not-after bound in the key list is wrong",
	audit.FailPseudonymKeyRequired: "pass --pseudonym-key and --pseudonym-key-id to verify full-form events",
}

// report prints the outcome and returns the exit code.
func report(w io.Writer, a verifyArgs, res audit.VerifyResult, stats runStats) int {
	if !res.OK {
		say(w, "FAILED: the ledger did not verify\n")
		say(w, "  first problem: %s\n", res.Failure)
		say(w, "  kind:          %s\n", res.Failure.Kind)
		say(w, "  events read:   %d\n", res.Events)
		if h, ok := failureHints[res.Failure.Kind]; ok {
			say(w, "  hint:          %s\n", h)
		}
		say(w, "Nothing after the first problem can be trusted.\n")
		return ExitVerifyFailed
	}
	say(w, "OK: the ledger verified\n")
	say(w, "  events:        %d", res.Events)
	if res.Events > 0 {
		say(w, " (seq %d to %d)", res.FirstSeq, res.LastSeq)
	}
	say(w, "\n  checkpoints:   %d", res.Checkpoints)
	if res.LastCheckpointSeq > 0 {
		say(w, " (newest covers seq %d)", res.LastCheckpointSeq)
	}
	say(w, "\n")
	if res.LastHash != "" {
		say(w, "  head hash:     %s\n", res.LastHash)
	}
	if stats.pseudonymized > 0 {
		say(w, "  pseudonymized: %d events were verified in pseudonymized form\n", stats.pseudonymized)
	}
	if a.anchorSeqSet {
		say(w, "  anchor:        started after seq %d; earlier events were not checked\n", a.anchorSeq)
	}
	if res.UnanchoredEvents > 0 {
		say(w, "  note:          %d events after the newest checkpoint are chained but not signed; they were accepted only because of --allow-unanchored\n", res.UnanchoredEvents)
	}
	if a.expectHead != "" {
		say(w, "  trusted head:  the ledger holds the expected event %s\n", a.expectHead[:strings.IndexByte(a.expectHead, ':')+9])
	} else {
		say(w, "  warning:       no --expect-head was given, so a ledger truncated or rewritten together with its checkpoints would still verify; compare the head hash with a copy kept off this host\n")
	}
	return ExitOK
}
