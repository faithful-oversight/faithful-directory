// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faithful-oversight/faithful-directory/internal/audit"
)

var epoch = time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)

// fixture is a small real ledger on disk plus the keys that go with it.
type fixture struct {
	dir        string
	events     string
	cps        string
	pubPEM     string
	pubList    string
	pseudoKey  string
	pseudoKeyB []byte
	pub        ed25519.PublicKey
	rawEvents  []audit.Event
	rawCPs     []audit.Checkpoint
}

func keyBytes(seed byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = seed + byte(i)
	}
	return k
}

func sampleEvent(tb testing.TB, clock audit.Clock) audit.Event {
	tb.Helper()
	d := audit.Defaults{
		Observer: audit.Observer{Product: audit.ProductName, Version: "0.0.0-test", NodeID: "node-1", DeploymentID: "dep-1", Location: "site-a"},
		TimeSync: func() audit.TimeSync { return audit.TimeSync{Source: "ntp", Synced: true, OffsetMS: 1} },
	}
	ok := true
	e, err := audit.NewWith(d, audit.ActionUserDelete).
		Message("Ada Admin deleted the account of Priya Shah.").
		Actor(audit.Actor{
			Type: audit.ActorUser, UID: "u-admin", Name: "Ada Admin", UPN: "ada@corp.example", Tier: "0", SessionUID: "sess-1",
			Auth: &audit.ActorAuth{Method: "password+totp", AMR: []string{"pwd", "otp"}, Assurance: "aal2", MFA: true},
		}).
		Source(audit.Endpoint{IP: "192.0.2.10", Port: 44321, Hostname: "ws1.corp.example", UserAgent: "test/1.0", DeviceID: "dev-1", DeviceCompliant: &ok}).
		Target(audit.Target{Type: audit.TargetUser, UID: "t-1", Name: "Priya Shah", DN: "CN=Priya Shah,OU=Staff,DC=corp,DC=example", Directory: "ad"}).
		Remote(audit.RemoteEndpoint{Hostname: "dc1.corp.example", IP: "192.0.2.53", Service: "ldaps", Tenant: "corp"}).
		Duration(42 * time.Millisecond).
		Authz(audit.Authorization{Decision: audit.DecisionAllow, Reasons: []string{"policy permits"}, PolicyIDs: []string{"pol-1"}, SoDChecked: true}).
		Build(clock)
	if err != nil {
		tb.Fatalf("building event: %v", err)
	}
	return e
}

func writeJSONL[T any](tb testing.TB, path string, items []T) {
	tb.Helper()
	var buf bytes.Buffer
	for _, it := range items {
		raw, err := json.Marshal(it)
		if err != nil {
			tb.Fatal(err)
		}
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		tb.Fatal(err)
	}
}

func readLines(tb testing.TB, path string) []string {
	tb.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		tb.Fatal(err)
	}
	return strings.SplitAfter(strings.TrimSuffix(string(b), "\n"), "\n")
}

func writeFile(tb testing.TB, path, content string) {
	tb.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil { //nolint:gosec // G703: test helper; callers pass paths under tb.TempDir()
		tb.Fatal(err)
	}
}

func newFixture(tb testing.TB) *fixture {
	tb.Helper()
	dir := tb.TempDir()
	f := &fixture{dir: dir, events: filepath.Join(dir, "events.jsonl"), cps: filepath.Join(dir, "checkpoints.jsonl")}
	priv := ed25519.NewKeyFromSeed(keyBytes(7))
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		tb.Fatal("not an Ed25519 key")
	}
	f.pub = pub
	signer, err := audit.NewEd25519Signer("k1", priv)
	if err != nil {
		tb.Fatal(err)
	}
	f.pseudoKeyB = keyBytes(100)
	pz, err := audit.NewPseudonymizer("pk1", f.pseudoKeyB)
	if err != nil {
		tb.Fatal(err)
	}
	clock := audit.NewManualClock(epoch)
	st, err := audit.OpenFileStore(f.events, f.cps)
	if err != nil {
		tb.Fatal(err)
	}
	l, err := audit.Open(tb.Context(), audit.Config{Store: st, Clock: clock, Signer: signer, Pseudonymizer: pz, CheckpointEvery: 3, Entropy: bytes.NewReader(bytes.Repeat([]byte{7, 9, 11, 13}, 4096))})
	if err != nil {
		tb.Fatal(err)
	}
	for range 6 {
		clock.Advance(time.Second)
		if _, err := l.Append(tb.Context(), sampleEvent(tb, clock)); err != nil {
			tb.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		tb.Fatal(err)
	}
	ef, _ := os.Open(f.events)
	defer func() { _ = ef.Close() }()
	if f.rawEvents, err = audit.ReadEventsJSONL(ef); err != nil {
		tb.Fatal(err)
	}
	cf, _ := os.Open(f.cps)
	defer func() { _ = cf.Close() }()
	if f.rawCPs, err = audit.ReadCheckpointsJSONL(cf); err != nil {
		tb.Fatal(err)
	}

	der, err := x509.MarshalPKIXPublicKey(f.pub)
	if err != nil {
		tb.Fatal(err)
	}
	f.pubPEM = filepath.Join(dir, "pub.pem")
	writeFile(tb, f.pubPEM, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	f.pubList = filepath.Join(dir, "pub.txt")
	writeFile(tb, f.pubList, "# checkpoint keys\nk1 "+hex.EncodeToString(f.pub)+"\n\n")
	f.pseudoKey = filepath.Join(dir, "pseudo.key")
	writeFile(tb, f.pseudoKey, hex.EncodeToString(f.pseudoKeyB)+"\n")
	return f
}

func (f *fixture) args(extra ...string) []string {
	return append([]string{"audit", "verify", "--events", f.events, "--checkpoints", f.cps, "--pubkey", f.pubList, "--pseudonym-key", f.pseudoKey, "--pseudonym-key-id", "pk1"}, extra...)
}

func run(tb testing.TB, args ...string) (code int, stdout, stderr string) {
	tb.Helper()
	var out, errb bytes.Buffer
	code = Run(tb.Context(), args, &out, &errb, "test-version")
	return code, out.String(), errb.String()
}

func TestFixtureShape(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if len(f.rawEvents) != 6 || len(f.rawCPs) != 2 {
		t.Fatalf("%d events, %d checkpoints", len(f.rawEvents), len(f.rawCPs))
	}
}

func TestVerifyOK(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	code, out, errs := run(t, f.args()...)
	if code != ExitOK {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, out, errs)
	}
	for _, want := range []string{"OK: the ledger verified", "events:        6 (seq 1 to 6)", "checkpoints:   2 (newest covers seq 6)", "head hash:     " + f.rawEvents[5].Integrity.Hash} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "not signed") || strings.Contains(out, "pseudonymized:") {
		t.Errorf("unexpected note in:\n%s", out)
	}
	if errs != "" {
		t.Errorf("stderr: %s", errs)
	}
}

func TestVerifyKeyFormats(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	b64 := filepath.Join(f.dir, "b64.txt")
	writeFile(t, b64, "k1 "+base64.StdEncoding.EncodeToString(f.pub)+"\n")
	rawURL := filepath.Join(f.dir, "b64url.txt")
	writeFile(t, rawURL, "k1\t"+base64.RawURLEncoding.EncodeToString(f.pub))
	for name, path := range map[string]string{"pem": f.pubPEM, "hex list": f.pubList, "base64 list": b64, "base64url list": rawURL} {
		args := f.args()
		args[7] = path
		if code, out, errs := run(t, args...); code != ExitOK {
			t.Errorf("%s: exit %d\n%s%s", name, code, out, errs)
		}
	}
	// A base64 pseudonymization key works as well.
	pk := filepath.Join(f.dir, "pk64")
	writeFile(t, pk, base64.StdEncoding.EncodeToString(f.pseudoKeyB))
	args := f.args()
	args[9] = pk
	if code, _, errs := run(t, args...); code != ExitOK {
		t.Errorf("base64 pseudonym key: exit %d %s", code, errs)
	}
}

func TestVerifyUnanchoredTail(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	// Drop the second checkpoint and the events it covers beyond seq 3.
	writeJSONL(t, f.cps, f.rawCPs[:1])
	writeJSONL(t, f.events, f.rawEvents[:5])
	// By default an unsigned tail is a failure (review finding 1).
	code, out, _ := run(t, f.args()...)
	if code != ExitVerifyFailed || !strings.Contains(out, "unanchored_tail") || !strings.Contains(out, "--allow-unanchored") {
		t.Fatalf("default must fail with a hint: exit %d\n%s", code, out)
	}
	// Allowing fewer events than the tail still fails; allowing it passes, with a note.
	if code, _, _ = run(t, f.args("--allow-unanchored", "1")...); code != ExitVerifyFailed {
		t.Errorf("a tail of 2 with --allow-unanchored 1: exit %d", code)
	}
	code, out, errs := run(t, f.args("--allow-unanchored", "2")...)
	if code != ExitOK {
		t.Fatalf("exit %d %s %s", code, out, errs)
	}
	if !strings.Contains(out, "2 events after the newest checkpoint are chained but not signed") || !strings.Contains(out, "no --expect-head") {
		t.Errorf("missing note or head warning:\n%s", out)
	}
}

// TestVerifyNoCheckpointsFails is the attack of review finding 1: every
// checkpoint deleted and the chain recomputed must not read as success.
func TestVerifyNoCheckpointsFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	// The forger needs no key: no personal data declared, no checkpoint
	// references, every hash recomputed.
	prev := strings.Repeat("0", 64)
	forged := make([]audit.Event, len(f.rawEvents))
	for i, e := range f.rawEvents {
		e.Message = "FORGED: nothing happened here."
		e.Privacy.PersonalData, e.Privacy.Pseudonymized = []string{}, false
		e.Integrity.PrevHash, e.Integrity.CheckpointID, e.Integrity.Hash = prev, "", ""
		h, err := audit.ComputeHash(e, nil)
		if err != nil {
			t.Fatal(err)
		}
		e.Integrity.Hash, prev = h, h
		forged[i] = e
	}
	writeJSONL(t, f.events, forged)
	writeFile(t, f.cps, "")
	code, out, _ := run(t, f.args()...)
	if code != ExitVerifyFailed || !strings.Contains(out, "unanchored_tail") {
		t.Fatalf("a ledger with no checkpoints must fail: exit %d\n%s", code, out)
	}
	// An operator who accepts the whole ledger as unsigned can say so.
	if code, out, _ = run(t, f.args("--allow-unanchored", "6")...); code != ExitOK {
		t.Fatalf("explicit allowance: exit %d\n%s", code, out)
	}
}

func TestVerifyExpectHead(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	last := f.rawEvents[5]
	head := strconv.FormatUint(last.Integrity.Seq, 10) + ":" + last.Integrity.Hash
	code, out, errs := run(t, f.args("--expect-head", head)...)
	if code != ExitOK || !strings.Contains(out, "trusted head:") || strings.Contains(out, "no --expect-head") {
		t.Fatalf("matching head: exit %d\n%s%s", code, out, errs)
	}
	// Truncation back to an earlier checkpoint verifies on its own but not against the head.
	writeJSONL(t, f.cps, f.rawCPs[:1])
	writeJSONL(t, f.events, f.rawEvents[:3])
	if code, _, _ = run(t, f.args()...); code != ExitOK {
		t.Fatalf("truncation to a checkpoint is invisible without an anchor, exit %d", code)
	}
	code, out, _ = run(t, f.args("--expect-head", head)...)
	if code != ExitVerifyFailed || !strings.Contains(out, "trusted_head_missing") {
		t.Fatalf("truncated ledger against the head: exit %d\n%s", code, out)
	}
	if code, out, _ = run(t, f.args("--min-checkpoint-seq", "6")...); code != ExitVerifyFailed || !strings.Contains(out, "checkpoint_too_old") {
		t.Fatalf("min checkpoint: exit %d\n%s", code, out)
	}
	if code, _, _ = run(t, f.args("--min-checkpoint-seq", "3")...); code != ExitOK {
		t.Fatalf("min checkpoint satisfied: exit %d", code)
	}
	// A different hash at the same sequence number is a rewrite.
	f2 := newFixture(t)
	bad := "6:" + strings.Repeat("a", 64)
	if code, out, _ = run(t, f2.args("--expect-head", bad)...); code != ExitVerifyFailed || !strings.Contains(out, "trusted_head_mismatch") {
		t.Fatalf("wrong head hash: exit %d\n%s", code, out)
	}
	for _, malformed := range []string{"6", "x:" + strings.Repeat("a", 64), "0:" + strings.Repeat("a", 64), "6:abc", "6:" + strings.Repeat("A", 64)} {
		if code, _, errs = run(t, f2.args("--expect-head", malformed)...); code != ExitInput || !strings.Contains(errs, "--expect-head") {
			t.Errorf("malformed head %q: exit %d %s", malformed, code, errs)
		}
	}
}

func TestVerifyPseudonymizedCopies(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	pz, _ := audit.NewPseudonymizer("pk1", f.pseudoKeyB)
	copies := make([]audit.Event, len(f.rawEvents))
	for i, e := range f.rawEvents {
		c, err := audit.Pseudonymize(e, pz)
		if err != nil {
			t.Fatal(err)
		}
		copies[i] = c
	}
	writeJSONL(t, f.events, copies)
	raw, _ := os.ReadFile(f.events)
	if strings.Contains(string(raw), "Priya") || strings.Contains(string(raw), "ada@corp") {
		t.Fatal("pseudonymized export still holds personal data")
	}
	// No pseudonymization key is needed or given.
	code, out, errs := run(t, "audit", "verify", "--events", f.events, "--checkpoints", f.cps, "--pubkey", f.pubList)
	if code != ExitOK {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	if !strings.Contains(out, "pseudonymized: 6 events were verified in pseudonymized form") {
		t.Errorf("missing pseudonymized note:\n%s", out)
	}
}

func TestVerifyNeedsPseudonymKeyForFullForm(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	code, out, _ := run(t, "audit", "verify", "--events", f.events, "--checkpoints", f.cps, "--pubkey", f.pubList)
	if code != ExitVerifyFailed {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{"FAILED", "pseudonym_key_required", "--pseudonym-key"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// A wrong key is a hash failure rather than a pass.
	wrong := filepath.Join(f.dir, "wrong.key")
	writeFile(t, wrong, hex.EncodeToString(keyBytes(200)))
	args := f.args()
	args[9] = wrong
	if code, out, _ := run(t, args...); code != ExitVerifyFailed || !strings.Contains(out, "hash_mismatch") {
		t.Errorf("wrong key: exit %d\n%s", code, out)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		damage func(t *testing.T, f *fixture)
		kind   string
		where  string
	}{
		{"edited field", func(t *testing.T, f *fixture) {
			t.Helper()
			lines := readLines(t, f.events)
			lines[2] = strings.Replace(lines[2], "deleted the account", "left the account alone", 1)
			writeFile(t, f.events, strings.Join(lines, ""))
		}, "hash_mismatch", "event #2"},
		{"deleted event", func(t *testing.T, f *fixture) {
			t.Helper()
			lines := readLines(t, f.events)
			writeFile(t, f.events, strings.Join(append(lines[:1:1], lines[2:]...), ""))
		}, "seq_gap", "event #1"},
		{"reordered events", func(t *testing.T, f *fixture) {
			t.Helper()
			lines := readLines(t, f.events)
			lines[3], lines[4] = lines[4], lines[3]
			writeFile(t, f.events, strings.Join(lines, ""))
		}, "seq_gap", "event #3"},
		{"duplicated seq", func(t *testing.T, f *fixture) {
			t.Helper()
			lines := readLines(t, f.events)
			writeFile(t, f.events, strings.Join(append(lines[:3:3], append([]string{lines[2]}, lines[3:]...)...), ""))
		}, "seq_duplicate", "event #3"},
		{"swapped checkpoint key", func(t *testing.T, f *fixture) {
			t.Helper()
			other, _, _ := ed25519.GenerateKey(bytes.NewReader(keyBytes(55)))
			writeFile(t, f.pubList, "k1 "+hex.EncodeToString(other)+"\n")
		}, "checkpoint_bad_signature", "checkpoint #0"},
		{"deleted checkpoint", func(t *testing.T, f *fixture) {
			t.Helper()
			writeJSONL(t, f.cps, f.rawCPs[1:])
		}, "checkpoint_chain", "checkpoint #0"},
		{"truncated beyond a checkpoint", func(t *testing.T, f *fixture) {
			t.Helper()
			writeJSONL(t, f.events, f.rawEvents[:4])
		}, "checkpoint_beyond_end", "checkpoint #1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			c.damage(t, f)
			code, out, errs := run(t, f.args()...)
			if code != ExitVerifyFailed {
				t.Fatalf("exit %d, want %d\n%s%s", code, ExitVerifyFailed, out, errs)
			}
			if !strings.Contains(out, "kind:          "+c.kind) || !strings.Contains(out, c.where) {
				t.Errorf("want %s at %q in:\n%s", c.kind, c.where, out)
			}
			if !strings.Contains(out, "Nothing after the first problem can be trusted.") {
				t.Errorf("no warning in:\n%s", out)
			}
		})
	}
}

func TestVerifyInputErrors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		do   func(t *testing.T, f *fixture) []string
		want string
	}{
		{"truncated last line", func(t *testing.T, f *fixture) []string {
			t.Helper()
			b, _ := os.ReadFile(f.events)
			writeFile(t, f.events, string(b[:len(b)-20]))
			return f.args()
		}, "truncated"},
		{"corrupt line", func(t *testing.T, f *fixture) []string {
			t.Helper()
			lines := readLines(t, f.events)
			lines[1] = "not json\n"
			writeFile(t, f.events, strings.Join(lines, ""))
			return f.args()
		}, "line 2"},
		{"corrupt checkpoint", func(t *testing.T, f *fixture) []string {
			t.Helper()
			writeFile(t, f.cps, "{\n")
			return f.args()
		}, "checkpoints file"},
		{"missing events", func(_ *testing.T, f *fixture) []string {
			a := f.args()
			a[3] = filepath.Join(f.dir, "nope")
			return a
		}, "events file"},
		{"missing checkpoints", func(_ *testing.T, f *fixture) []string {
			a := f.args()
			a[5] = filepath.Join(f.dir, "nope")
			return a
		}, "checkpoints file"},
		{"missing pubkey", func(_ *testing.T, f *fixture) []string {
			a := f.args()
			a[7] = filepath.Join(f.dir, "nope")
			return a
		}, "public key file"},
		{"missing pseudonym key", func(_ *testing.T, f *fixture) []string {
			a := f.args()
			a[9] = filepath.Join(f.dir, "nope")
			return a
		}, "pseudonymization key file"},
		{"pseudonym key not text", func(t *testing.T, f *fixture) []string {
			t.Helper()
			writeFile(t, f.pseudoKey, "this is not a key!")
			return f.args()
		}, "hex or base64"},
		{"pseudonym key too short", func(t *testing.T, f *fixture) []string {
			t.Helper()
			writeFile(t, f.pseudoKey, "abcd")
			return f.args()
		}, "pseudonymization key"},
		{"pseudonym key id invalid", func(_ *testing.T, f *fixture) []string {
			a := f.args()
			a[11] = "bad id"
			return a
		}, "pseudonymization key"},
		{"empty ledger", func(t *testing.T, f *fixture) []string {
			t.Helper()
			writeFile(t, f.events, "")
			writeFile(t, f.cps, "")
			return f.args()
		}, "nothing to verify"},
		{"bad anchor hash", func(_ *testing.T, f *fixture) []string {
			return f.args("--anchor-seq", "3", "--anchor-hash", "xyz")
		}, "--anchor-hash"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			code, out, errs := run(t, c.do(t, f)...)
			if code != ExitInput {
				t.Fatalf("exit %d, want %d\n%s%s", code, ExitInput, out, errs)
			}
			if !strings.Contains(errs, c.want) || !strings.Contains(errs, "NOT verified") {
				t.Errorf("stderr lacks %q:\n%s", c.want, errs)
			}
			if strings.Contains(out, "OK") {
				t.Errorf("stdout claims success: %s", out)
			}
		})
	}
}

func TestVerifyAnchor(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tail := filepath.Join(f.dir, "tail.jsonl")
	writeJSONL(t, tail, f.rawEvents[3:])
	tailCPs := filepath.Join(f.dir, "tail-cps.jsonl")
	writeJSONL(t, tailCPs, f.rawCPs[1:])
	args := []string{
		"audit", "verify", "--events", tail, "--checkpoints", tailCPs, "--pubkey", f.pubList,
		"--pseudonym-key", f.pseudoKey, "--pseudonym-key-id", "pk1",
		"--anchor-seq", "3", "--anchor-hash", f.rawEvents[2].Integrity.Hash,
	}
	code, out, errs := run(t, args...)
	if code != ExitOK {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	if !strings.Contains(out, "started after seq 3") || !strings.Contains(out, "seq 4 to 6") {
		t.Errorf("%s", out)
	}
	args[len(args)-1] = strings.Repeat("0", 64)
	if code, out, _ := run(t, args...); code != ExitVerifyFailed || !strings.Contains(out, "prev_hash_mismatch") {
		t.Errorf("wrong anchor: exit %d\n%s", code, out)
	}
}

func TestVerifyInterrupted(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out, errb bytes.Buffer
	if code := Run(ctx, f.args(), &out, &errb, "v"); code != ExitInput {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(errb.String(), "interrupted") || strings.Contains(out.String(), "OK") {
		t.Errorf("stdout %q stderr %q", out.String(), errb.String())
	}
}

func TestUsageErrors(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	cases := map[string][]string{
		"no args":           nil,
		"unknown command":   {"frobnicate"},
		"audit alone":       {"audit"},
		"audit unknown sub": {"audit", "frobnicate"},
		"version extra":     {"version", "now"},
		"missing events":    {"audit", "verify", "--checkpoints", f.cps, "--pubkey", f.pubList},
		"missing cps":       {"audit", "verify", "--events", f.events, "--pubkey", f.pubList},
		"missing pubkey":    {"audit", "verify", "--events", f.events, "--checkpoints", f.cps},
		"unknown flag":      {"audit", "verify", "--bogus"},
		"extra argument":    append(f.args(), "stray"),
		"pseudonym alone":   {"audit", "verify", "--events", f.events, "--checkpoints", f.cps, "--pubkey", f.pubList, "--pseudonym-key", f.pseudoKey},
		"pseudonym id only": {"audit", "verify", "--events", f.events, "--checkpoints", f.cps, "--pubkey", f.pubList, "--pseudonym-key-id", "pk1"},
		"anchor seq only":   append(f.args(), "--anchor-seq", "3"),
		"anchor hash only":  append(f.args(), "--anchor-hash", strings.Repeat("a", 64)),
		"bad anchor seq":    append(f.args(), "--anchor-seq", "abc", "--anchor-hash", strings.Repeat("a", 64)),
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			code, out, errs := run(t, args...)
			if code != ExitUsage {
				t.Fatalf("exit %d, want %d\n%s%s", code, ExitUsage, out, errs)
			}
			if errs == "" {
				t.Error("nothing on stderr")
			}
			if out != "" {
				t.Errorf("stdout should be empty on a usage error: %q", out)
			}
		})
	}
}

func TestHelpAndVersion(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"help"}, {"--help"}, {"-h"}, {"audit", "help"}, {"audit", "-h"}} {
		code, out, _ := run(t, args...)
		if code != ExitOK || !strings.Contains(out, "audit verify") {
			t.Errorf("%v: exit %d out %q", args, code, out)
		}
	}
	code, out, errs := run(t, "audit", "verify", "-h")
	if code != ExitOK || !strings.Contains(errs, "Exit codes") || out != "" {
		t.Errorf("verify -h: exit %d out %q err %q", code, out, errs)
	}
	for _, v := range []string{"version", "--version", "-version"} {
		code, out, _ := run(t, v)
		if code != ExitOK || out != "fdirctl test-version\n" {
			t.Errorf("%s: exit %d out %q", v, code, out)
		}
	}
}

func TestPublicKeyFiles(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	rsaLike, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&rsaLike.PublicKey)
	pemOf := func(typ string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
	}
	edDER, _ := x509.MarshalPKIXPublicKey(f.pub)
	cases := map[string]string{
		"not an ed25519 key": pemOf("PUBLIC KEY", der),
		"wrong block type":   pemOf("PRIVATE KEY", edDER),
		"garbage der":        pemOf("PUBLIC KEY", []byte("garbage")),
		"two blocks":         pemOf("PUBLIC KEY", edDER) + pemOf("PUBLIC KEY", edDER),
		"truncated pem":      "-----BEGIN PUBLIC KEY-----\nAAAA\n",
		"list one field":     "k1\n",
		"list three fields":  "k1 aa bb\n",
		"list bad key":       "k1 not-a-key\n",
		"list short key":     "k1 abcd\n",
		"list duplicate":     "k1 " + hex.EncodeToString(f.pub) + "\nk1 " + hex.EncodeToString(f.pub) + "\n",
		"list empty":         "# only a comment\n\n",
	}
	for name, content := range cases {
		path := filepath.Join(f.dir, strings.ReplaceAll(name, " ", "_"))
		writeFile(t, path, content)
		args := f.args()
		args[7] = path
		code, out, errs := run(t, args...)
		if code != ExitInput || !strings.Contains(errs, "public key file") {
			t.Errorf("%s: exit %d\n%s%s", name, code, out, errs)
		}
	}
}

func TestVerifyStopsAtFirstFailureInLargeFile(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	// 600 copies of one valid line fail verification at the second event; the
	// large file is streamed and reading stops at the first failure.
	lines := readLines(t, f.events)
	writeFile(t, f.events, strings.Repeat(lines[0], 600))
	code, out, errs := run(t, f.args()...)
	if code != ExitVerifyFailed {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	if !strings.Contains(out, "seq_duplicate") && !strings.Contains(out, "seq_order") {
		t.Errorf("%s", out)
	}
}

func TestExitCodeValues(t *testing.T) {
	t.Parallel()
	// Scripts depend on these numbers; they match cmd/faithful-directory where the meanings overlap.
	if ExitOK != 0 || ExitVerifyFailed != 1 || ExitUsage != 2 || ExitInput != 3 || ExitInternal != 4 {
		t.Errorf("exit codes changed: %d %d %d %d %d", ExitOK, ExitVerifyFailed, ExitUsage, ExitInput, ExitInternal)
	}
}

// A bare PEM key stands for one key id: the first checkpoint's, or --key-id.
func TestVerifyKeyID(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	pemArgs := func(extra ...string) []string {
		a := f.args(extra...)
		a[7] = f.pubPEM
		return a
	}
	if code, out, errs := run(t, pemArgs()...); code != ExitOK {
		t.Fatalf("PEM key without --key-id: exit %d\n%s%s", code, out, errs)
	}
	if code, out, errs := run(t, pemArgs("--key-id", "k1")...); code != ExitOK {
		t.Fatalf("--key-id k1: exit %d\n%s%s", code, out, errs)
	}
	// Naming another id: the records carry k1, so they are not covered by this key.
	code, out, _ := run(t, pemArgs("--key-id", "attacker-key")...)
	if code != ExitVerifyFailed || !strings.Contains(out, "event_unknown_key") {
		t.Fatalf("wrong --key-id: exit %d\n%s", code, out)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{f.args("--key-id", "k1"), "applies only to a PEM public key"},
		{pemArgs("--key-id", "bad id!"), "--key-id"},
	} {
		if code, _, errs := run(t, c.args...); code != ExitInput || !strings.Contains(errs, c.want) {
			t.Errorf("exit %d %s (want %q)", code, errs, c.want)
		}
	}
}
