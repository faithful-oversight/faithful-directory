// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// Round 3 review tests: R3-3 to R3-17 and the info items.

// escapeFor is the visible escape Build writes for r.
func escapeFor(r rune) string { return fmt.Sprintf(`\u{%04X}`, r) }

// hasEscape reports whether e records an escape of kind at path.
func hasEscape(e Event, path, kind string) bool {
	for _, x := range e.Privacy.Escapes {
		if x.Path == path && x.Kind == kind {
			return true
		}
	}
	return false
}

// hasRedaction reports whether e records a redaction of kind at path.
func hasRedaction(e Event, path, kind string) bool {
	for _, x := range e.Privacy.Redactions {
		if x.Path == path && x.Kind == kind {
			return true
		}
	}
	return false
}

func r3Builder(t *testing.T) *Builder {
	t.Helper()
	return sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate))
}

func r3Build(t *testing.T, b *Builder) Event {
	t.Helper()
	e, err := b.Build(NewManualClock(testEpoch))
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if err := Validate(e); err != nil {
		t.Fatalf("Validate of a built event: %v", err)
	}
	return e
}

// R3-3: raw error text from a directory ("\n\x00") builds in every text field.
func TestR3_3RawErrorTextBuilds(t *testing.T) {
	t.Parallel()
	const raw = "00002028: error\n\x00 at CN=a\u200b\u202e,DC=corp\r\n"
	clock := NewManualClock(testEpoch)
	spec := mustSpec(t, ActionUserUpdate)
	b := sampleBuilder(testDefaults(), spec)
	b.Message(raw)
	b.Outcome(StatusFailure, "E1", raw)
	b.Actor(Actor{Type: ActorUser, UID: "u-admin", Name: raw, UPN: "ada@corp.example", Auth: &ActorAuth{Method: "pw"}})
	b.Target(Target{Type: TargetUser, UID: "t2", Name: raw, DN: raw})
	b.Change("description", OpReplace, "tab\tkept\nline\r\n", raw)
	e, err := b.Build(clock)
	if err != nil {
		t.Fatalf("raw directory text blocked the action: %v", err)
	}
	for _, c := range []struct{ path, val string }{
		{"message", e.Message}, {"status_detail", e.StatusDetail}, {"actor.name", e.Actor.Name},
		{"targets[1].name", e.Targets[1].Name}, {"targets[1].dn", e.Targets[1].DN},
	} {
		if strings.ContainsAny(c.val, "\n\r\x00\u200b\u202e") {
			t.Errorf("%s still holds a raw character: %q", c.path, c.val)
		}
		for _, k := range []string{escapeControl, escapeInvisible, escapeBidi} {
			if !hasEscape(e, c.path, k) {
				t.Errorf("%s: no %s escape recorded: %v", c.path, k, e.Privacy.Escapes)
			}
		}
	}
	if !strings.Contains(e.Message, `error\u{000A}\u{0000} at`) {
		t.Errorf("message = %q", e.Message)
	}
	ch := e.Changes[len(e.Changes)-1]
	if ch.Before != "tab\tkept\nline\r\n" {
		t.Errorf("a change value lost its tab and line breaks: %q", ch.Before)
	}
	if after, _ := ch.After.(string); strings.ContainsAny(after, "\x00\u200b\u202e") || !strings.Contains(after, `\u{0000}`) || !strings.Contains(after, "\n") {
		t.Errorf("change value after = %q", after)
	}
	if !hasEscape(e, fmt.Sprintf("changes[%d].after", len(e.Changes)-1), escapeControl) {
		t.Errorf("change value escape not recorded: %v", e.Privacy.Escapes)
	}
	// Names carrying characters other than the three allowed in change values.
	raw2 := e
	raw2.Message = "a\nb"
	raw2.Privacy.Escapes = nil
	if err := Validate(raw2); err == nil {
		t.Error("a hand-built event with a raw line feed in its message validated")
	}
	raw3 := e
	raw3.Changes = append([]Change{}, e.Changes...)
	raw3.Changes[len(raw3.Changes)-1].After = "x\x00y"
	if err := Validate(raw3); err == nil {
		t.Error("a hand-built change value with NUL validated")
	}
}

// The escape records have the shape {path, kind} and are never text.
func TestR3_3EscapesShape(t *testing.T) {
	t.Parallel()
	e := r3Build(t, r3Builder(t).Message("a\u200bb\u202ec\nd\u2028e"))
	raw, err := json.Marshal(e.Privacy.Escapes)
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"path":"message","kind":"bidi"},{"path":"message","kind":"control"},{"path":"message","kind":"invisible"},{"path":"message","kind":"line-separator"}]`
	if string(raw) != want {
		t.Errorf("escapes = %s", raw)
	}
	if !strings.Contains(e.Message, `a\u{200B}b\u{202E}c\u{000A}d\u{2028}e`) {
		t.Errorf("message = %q", e.Message)
	}
}

// Joiners stay literal; the encoders still neutralize them.
func TestR3_3JoinersStayLiteral(t *testing.T) {
	t.Parallel()
	e := r3Build(t, r3Builder(t).Message("Mehr\u200cdad \U0001F469\u200d\U0001F4BB"))
	if e.Message != "Mehr\u200cdad \U0001F469\u200d\U0001F4BB" || len(e.Privacy.Escapes) != 0 {
		t.Errorf("joiners were changed: %q %v", e.Message, e.Privacy.Escapes)
	}
}

// An event with escapes round-trips through a ledger and verifies.
func TestR3_3EscapedEventIsAppended(t *testing.T) {
	t.Parallel()
	l, store, _ := newTestLedger(t, 1)
	e := r3Build(t, r3Builder(t).Message("x\u200by"))
	if _, err := l.Append(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	res := mustVerify(t, mustEvents(t, store), mustCheckpoints(t, store), strictOpts(t))
	if !res.OK {
		t.Fatalf("verify: %s", res.Failure)
	}
}

// R3-7: redact, then escape, then truncate: transformed values always fit,
// and nothing of a secret survives the cut.
func TestR3_7TransformedValuesFit(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"4091 bytes with one assignment": strings.Repeat("a", 4091-len(" pwd=abc123")) + " pwd=abc123",
		"connection strings":             strings.Repeat("Server=db01;Uid=app;Pwd=abc123;", 4064/len("Server=db01;Uid=app;Pwd=abc123;")),
		"control characters":             strings.Repeat("\x01", 1500),
	}
	for name, v := range cases {
		e := r3Build(t, r3Builder(t).Change("info", OpReplace, nil, v))
		ch := e.Changes[len(e.Changes)-1]
		if strings.Contains(fmt.Sprint(ch.After), "abc123") {
			t.Errorf("%s: the secret survived", name)
		}
		if after, _ := ch.After.(string); len(after) > DefaultMaxValueBytes {
			t.Errorf("%s: %d bytes stored", name, len(after))
		}
	}
	// The hash is of the full transformed value, and a secret that straddles
	// the cut is not in the stored prefix.
	v := strings.Repeat("a", 4080) + " password=Hunter2xyz! more"
	e := r3Build(t, r3Builder(t).Change("info", OpReplace, nil, v))
	ch := e.Changes[len(e.Changes)-1]
	full := strings.Repeat("a", 4080) + " password=[REDACTED:secret-assignment] more"
	sum := sha256.Sum256([]byte(full))
	if !ch.Truncated || ch.AfterSHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("truncated=%v sha=%s", ch.Truncated, ch.AfterSHA256)
	}
	if after, _ := ch.After.(string); strings.Contains(after, "Hunter2") || len(after) > DefaultMaxValueBytes || !strings.HasPrefix(full, after) {
		t.Errorf("stored prefix = ...%q", after[4070:])
	}
	// Other strings: a message that fits before the transformation and does not after.
	msg := strings.Repeat("\x01", 120) + " pw=abc123 tail"
	e = r3Build(t, r3Builder(t).Message(msg))
	if len(e.Message) > maxMessageBytes || strings.Contains(e.Message, "abc123") {
		t.Errorf("message = %d bytes: %q", len(e.Message), e.Message)
	}
	long := strings.Repeat("\x02", 1000)
	e = r3Build(t, r3Builder(t).Message(long))
	if len(e.Message) > maxMessageBytes || !hasEscape(e, "message", escapeTruncated) {
		t.Errorf("a message grown by escapes: %d bytes, escapes %v", len(e.Message), e.Privacy.Escapes)
	}
	name := strings.Repeat("\x03", 300)
	b := r3Builder(t)
	b.Target(Target{Type: TargetUser, UID: "t3", Name: name})
	e = r3Build(t, b)
	if n := e.Targets[len(e.Targets)-1].Name; len(n) > maxStringBytes || !hasEscape(e, fmt.Sprintf("targets[%d].name", len(e.Targets)-1), escapeTruncated) {
		t.Errorf("a name grown by escapes: %d bytes", len(n))
	}
	// A claim of truncation is believed only where text could have been cut.
	bad := e
	bad.Privacy.Escapes = append(append([]Escape{}, e.Privacy.Escapes...), Escape{Path: "actor.uid", Kind: escapeTruncated})
	if Validate(bad) == nil {
		t.Error("a truncation claim for a short string validated")
	}
}

// R3-10: a secret in an attribute name is redacted at a path Validate accepts.
func TestR3_10RedactionUnderAttributePath(t *testing.T) {
	t.Parallel()
	e := r3Build(t, r3Builder(t).Change("x-secret=abcdefgh", OpAdd, nil, "v"))
	ch := e.Changes[len(e.Changes)-1]
	if strings.Contains(ch.Attribute, "abcdefgh") || !strings.Contains(ch.Attribute, "[REDACTED:") {
		t.Errorf("attribute = %q", ch.Attribute)
	}
	if !hasRedaction(e, fmt.Sprintf("changes[%d].attribute", len(e.Changes)-1), "secret-assignment") {
		t.Errorf("redactions = %v", e.Privacy.Redactions)
	}
	for _, path := range []string{"changes[0].attribute", "changes[12].before_sha256", "changes[3].after"} {
		var p problems
		validateRedactions(&p, "privacy.redactions", []Redaction{{Path: path, Kind: "jwt"}}, redactionKinds)
		if len(p.list) != 0 {
			t.Errorf("%s: %v", path, p.list)
		}
	}
	for _, path := range []string{"changes[0].after.password", "changes[0].before[1]"} {
		var p problems
		validateRedactions(&p, "privacy.redactions", []Redaction{{Path: path, Kind: "jwt"}}, redactionKinds)
		if len(p.list) == 0 {
			t.Errorf("%s accepted: a member name below a value is never recorded", path)
		}
	}
}

// R3-4: no budget of keyword hits can be used up by decoys.
func TestR3_4NoKeywordBudget(t *testing.T) {
	t.Parallel()
	key := "api" + "_key=sk_live_" + "abcdef123456"
	decoyCount := 1000 // 5,000 in the nightly run
	if os.Getenv("FD_EXHAUSTIVE") == "1" {
		decoyCount = 5000
	}
	cases := map[string]string{
		"decoys then key":  strings.Repeat("secret: no ", 64) + key,
		"many decoys":      strings.Repeat("secret: no ", decoyCount) + key,
		"decoys of pw":     strings.Repeat("pw=abcdef ", 204),
		"redacted decoys":  strings.Repeat("password=[REDACTED:secret-assignment] ", 300) + key,
		"phrase decoys":    strings.Repeat("password is no ", 300) + "password Winter2026!",
		"assignments only": strings.Repeat("secret = x ", 100) + key,
	}
	for name, s := range cases {
		out, kinds := RedactString(s, true)
		if len(kinds) == 0 {
			t.Errorf("%s: nothing was redacted", name)
		}
		if fs := scanText(out, classFree); len(fs) != 0 {
			t.Errorf("%s: still matches %s", name, patternNames(fs))
		}
		if strings.Contains(out, "sk_live") || strings.Contains(out, "abcdef ") || strings.Contains(out, "Winter2026") {
			t.Errorf("%s: a secret survived", name)
		}
		if len(ScanSecrets(s)) == 0 && name != "phrase decoys" {
			t.Errorf("%s: ScanSecrets missed it", name)
		}
	}
	// The same through Build, in a change value and in the message.
	decoys := strings.Repeat("secret: no ", 64)
	e := r3Build(t, r3Builder(t).Change("script", OpReplace, nil, decoys+key).Message(decoys+key))
	for i, out := range outputsOf(t, e) {
		if strings.Contains(out, "sk_live") {
			t.Errorf("output %d keeps the key", i)
		}
	}
	// Linear cost: a large hostile string takes well under a second.
	big := strings.Repeat("password=x pw: a secret=abcdef ", 4000)
	start := time.Now()
	RedactString(big, true)
	ScanSecrets(big)
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("scanning %d bytes took %v", len(big), d)
	}
}

// R3-5: redaction never removes text outside the matched secret.
func TestR3_5RedactionStaysInsideTheSecret(t *testing.T) {
	t.Parallel()
	pemHeader := "-----BEGIN " + "PRIVATE KEY-----"
	pemEnd := "-----END " + "PRIVATE KEY-----"
	body := "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\nVJTUt9Us8cKjMzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNb\nvJZHtCSuYEvuNMLp4Nl=="
	free := []struct{ name, in, want string }{
		{"pem header only", "Disabled " + pemHeader + " in OU=Tier0 for ticket CHG-1234 by ada", "Disabled [REDACTED:pem-private-key] in OU=Tier0 for ticket CHG-1234 by ada"},
		{"pem header and body", "key " + pemHeader + "\n" + body + "\nthen OU=Tier0 stays", `key [REDACTED:pem-private-key]\u{000A}then OU=Tier0 stays`},
		{"pem with footer", "key " + pemHeader + "\n" + body + "\n" + pemEnd + " done", "key [REDACTED:pem-private-key] done"},
		{"flight reason", "flight FLT-1842, step c1: " + pemHeader + " ok", "flight FLT-1842, step c1: [REDACTED:pem-private-key] ok"},
		{"quoted sentence", `Disabled pwd="x for ticket CHG-1234 in OU=Tier0" by ada`, `Disabled pwd="x for ticket CHG-1234 in OU=Tier0" by ada`},
		{"long quoted sentence", `Reset pwd="Hunter2xy for ticket CHG-1234 in OU=Tier0" by ada`, `Reset pwd="[REDACTED:secret-assignment] for ticket CHG-1234 in OU=Tier0" by ada`},
		{"short quoted password", `secret = "Spring 2027"`, `secret = "[REDACTED:secret-assignment]"`},
		{"dn in message", "Disabled CN=pwd=hunter22,OU=Tier0,OU=Admins,DC=corp,DC=example today", "Disabled CN=pwd=[REDACTED:secret-assignment],OU=Tier0,OU=Admins,DC=corp,DC=example today"},
		{"timespan", "Password max age changed to 42.00:00:00", "Password max age changed to 42.00:00:00"},
		{"timestamp", "Password expiry set to 2026-12-31T23:59:59Z", "Password expiry set to 2026-12-31T23:59:59Z"},
		{"date", "Password expiry set to 2026-12-31", "Password expiry set to 2026-12-31"},
		{"iso duration", "Password max age is P90D", "Password max age is P90D"},
		{"asia group", "Added to ASIAPACIFICFINANCE01 by ada", "Added to ASIAPACIFICFINANCE01 by ada"},
	}
	for _, c := range free {
		e, err := r3Builder(t).Message(c.in).Build(NewManualClock(testEpoch))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if e.Message != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, e.Message, c.want)
		}
	}
	// Identity fields: only self-delimiting patterns, and never the rest of the name.
	names := []struct{ name, dn, wantDN string }{
		{"pwd assignment", "CN=pwd=x,OU=Tier0,OU=Admins,DC=corp,DC=example", "CN=pwd=x,OU=Tier0,OU=Admins,DC=corp,DC=example"},
		{"secret assignment", "CN=Secret=ab,OU=Tier0,OU=Admins,DC=corp,DC=example", "CN=Secret=ab,OU=Tier0,OU=Admins,DC=corp,DC=example"},
		{"pem header", "CN=" + pemHeader + ",OU=Tier0,OU=Admins,DC=corp,DC=example", "CN=[REDACTED:pem-private-key],OU=Tier0,OU=Admins,DC=corp,DC=example"},
		{"aws-looking group", "CN=ASIAPACIFICFINANCE01,OU=Groups,DC=corp,DC=example", "CN=ASIAPACIFICFINANCE01,OU=Groups,DC=corp,DC=example"},
		{"real aws id", "CN=" + fakeAWSKey() + ",OU=Groups,DC=corp,DC=example", "CN=" + fakeAWSKey() + ",OU=Groups,DC=corp,DC=example"},
		{"github token", "CN=" + fakeGitHubToken() + ",OU=Tier0,DC=corp", "CN=[REDACTED:github-token],OU=Tier0,DC=corp"},
	}
	for _, c := range names {
		b := r3Builder(t)
		b.Target(Target{Type: TargetUser, UID: "g1", Name: c.dn, DN: c.dn})
		e, err := b.Build(NewManualClock(testEpoch))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := e.Targets[len(e.Targets)-1].DN; got != c.wantDN {
			t.Errorf("%s: dn %q, want %q", c.name, got, c.wantDN)
		}
	}
	// The AWS key ID is still found in a change value, and the group name is not.
	e := r3Build(t, r3Builder(t).Change("description", OpReplace, "ASIAPACIFICFINANCE01", "key "+fakeAWSKey()))
	ch := e.Changes[len(e.Changes)-1]
	if ch.Before != "ASIAPACIFICFINANCE01" || strings.Contains(fmt.Sprint(ch.After), "QQQQ") {
		t.Errorf("change before=%v after=%v", ch.Before, ch.After)
	}
	// Redaction is idempotent and never adds text outside spans.
	in := "a pw=abc123 b, secret: Tr0ub4dor&3 c"
	once, _ := RedactString(in, true)
	twice, _ := RedactString(once, true)
	if once != twice || !strings.HasPrefix(once, "a pw=[REDACTED:") {
		t.Errorf("once %q, twice %q", once, twice)
	}
}

// slowStore holds the ledger inside AppendEvent until released.
type slowStore struct {
	*MemoryStore
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *slowStore) AppendEvent(ctx context.Context, e Event) error {
	s.once.Do(func() {
		close(s.entered)
		<-s.release
	})
	return s.MemoryStore.AppendEvent(ctx, e)
}

// R3-8: what is validated is what is stored, even if the caller keeps changing its event.
func TestR3_8AppendWorksOnACopy(t *testing.T) {
	t.Parallel()
	store := &slowStore{MemoryStore: NewMemoryStore(), entered: make(chan struct{}), release: make(chan struct{})}
	clock := NewManualClock(testEpoch)
	l, err := Open(t.Context(), Config{
		Store: store, Clock: clock, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t),
		CheckpointEvery: 100, Entropy: &seqReader{n: 1 << 40},
	})
	if err != nil {
		t.Fatal(err)
	}
	var first sync.WaitGroup
	first.Add(1)
	go func() {
		defer first.Done()
		if _, err := l.Append(t.Context(), buildSample(t, testDefaults(), clock, ActionUserCreate)); err != nil {
			t.Error(err)
		}
	}()
	<-store.entered // the first append holds the lock
	copied := make(chan struct{})
	l.afterCopy = func() { close(copied) } // set after the first append passed this point
	shared := map[string]any{"k": "v"}
	e := buildSample(t, testDefaults(), clock, ActionUserCreate)
	e.Changes = []Change{{Attribute: "blob", Operation: OpAdd, After: shared}}
	var second sync.WaitGroup
	second.Add(1)
	var appendErr error
	go func() {
		defer second.Done()
		_, appendErr = l.Append(t.Context(), e)
	}()
	<-copied // the second append holds its own copy and is waiting for the lock
	shared["k"] = "-----BEGIN " + "PRIVATE KEY----- " + strings.Repeat("A", 40)
	shared["password"] = "hunter2hunter2"
	close(store.release)
	first.Wait()
	second.Wait()
	if appendErr != nil {
		t.Fatalf("the second append failed: %v", appendErr)
	}
	evs := mustEvents(t, store.MemoryStore)
	if len(evs) != 2 {
		t.Fatalf("%d events stored", len(evs))
	}
	if err := Validate(stripIntegrity(evs[1])); err != nil {
		t.Fatalf("the stored event does not validate: %v", err)
	}
	if raw, _ := json.Marshal(evs[1]); strings.Contains(string(raw), "PRIVATE") || strings.Contains(string(raw), "hunter2") {
		t.Errorf("a value written after Append was called is in the stored event: %s", raw)
	}
}

func stripIntegrity(e Event) Event {
	e.Integrity = Integrity{}
	return e
}

// R3-9: Close leaves nothing unsigned, and nothing can be appended behind it.
func TestR3_9CloseSignsEverything(t *testing.T) {
	t.Parallel()
	store := NewMemoryStore()
	clock := NewManualClock(testEpoch)
	var l *Ledger
	var lateErr, noteErr, cpErr error
	var calls atomic.Int32
	cfg := Config{
		Store: keepOpenStore{store}, Clock: clock, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t),
		CheckpointEvery: 100, Entropy: &seqReader{n: 1 << 40},
		OnCheckpoint: func(Checkpoint) {
			n := calls.Add(1)
			if n == 1 {
				// During round 1: an ordinary event is refused, a note is accepted.
				_, lateErr = l.Append(context.Background(), buildSample(t, testDefaults(), clock, ActionUserCreate))
				_, noteErr = l.Append(context.Background(), buildSample(t, testDefaults(), clock, ActionAuditCheckpoint))
				_, cpErr = l.Checkpoint(context.Background())
			}
			// Every call writes a note; the one for the last checkpoint is refused.
			_, _ = l.Append(context.Background(), buildSample(t, testDefaults(), clock, ActionAuditCheckpoint))
		},
	}
	var err error
	if l, err = Open(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		clock.Advance(time.Second)
		if _, err := l.Append(t.Context(), buildSample(t, testDefaults(), clock, ActionUserCreate)); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(lateErr, ErrClosed) {
		t.Errorf("an ordinary Append during Close: %v", lateErr)
	}
	if noteErr != nil {
		t.Errorf("a checkpoint note during Close: %v", noteErr)
	}
	if !errors.Is(cpErr, ErrClosed) {
		t.Errorf("Checkpoint during Close: %v", cpErr)
	}
	evs, cps := mustEvents(t, store), mustCheckpoints(t, store)
	if res := mustVerify(t, evs, cps, strictOpts(t)); !res.OK {
		t.Fatalf("strict verification after Close: %s (%d events, last checkpoint at %d)", res.Failure, len(evs), cps[len(cps)-1].Seq)
	}
	if last := cps[len(cps)-1]; last.Seq != uint64(len(evs)) {
		t.Errorf("last checkpoint covers %d of %d events", last.Seq, len(evs))
	}
	if _, err := l.Checkpoint(t.Context()); !errors.Is(err, ErrClosed) {
		t.Errorf("Checkpoint after Close: %v", err)
	}
	if _, err := l.Append(t.Context(), buildSample(t, testDefaults(), clock, ActionAuditCheckpoint)); !errors.Is(err, ErrClosed) {
		t.Errorf("Append after Close: %v", err)
	}
	if err := l.Tick(t.Context()); err != nil {
		t.Errorf("Tick after Close: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

// R3-9: concurrent appenders racing with Close never leave an unsigned event.
func TestR3_9CloseRacingAppenders(t *testing.T) {
	t.Parallel()
	store := NewMemoryStore()
	clock := NewManualClock(testEpoch)
	l, err := Open(t.Context(), Config{
		Store: keepOpenStore{store}, Clock: clock, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t),
		CheckpointEvery: 100, Entropy: &seqReader{n: 1 << 40},
	})
	if err != nil {
		t.Fatal(err)
	}
	e := buildSample(t, testDefaults(), clock, ActionUserCreate)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				if _, err := l.Append(context.Background(), e); err != nil && !errors.Is(err, ErrClosed) {
					t.Error(err)
					return
				}
			}
		}()
	}
	time.Sleep(5 * time.Millisecond)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	evs, cps := mustEvents(t, store), mustCheckpoints(t, store)
	if len(evs) > 0 {
		if res := mustVerify(t, evs, cps, strictOpts(t)); !res.OK {
			t.Fatalf("strict verification: %s", res.Failure)
		}
	}
}

// R3-16: an idle ledger stops writing once its checkpoint is signed.
func TestR3_16IdleLedgerQuiesces(t *testing.T) {
	t.Parallel()
	store := NewMemoryStore()
	clock := NewManualClock(testEpoch)
	var l *Ledger
	cfg := Config{
		Store: keepOpenStore{store}, Clock: clock, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t),
		CheckpointEvery: 100, CheckpointInterval: 5 * time.Minute, Entropy: &seqReader{n: 1 << 40},
		OnCheckpoint: func(Checkpoint) {
			_, _ = l.Append(context.Background(), buildSample(t, testDefaults(), clock, ActionAuditCheckpoint))
		},
	}
	var err error
	if l, err = Open(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(t.Context(), buildSample(t, testDefaults(), clock, ActionUserCreate)); err != nil {
		t.Fatal(err)
	}
	for range 24 { // two idle hours in five-minute steps
		clock.Advance(5 * time.Minute)
		if err := l.Tick(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if n, c := len(mustEvents(t, store)), len(mustCheckpoints(t, store)); n != 2 || c != 1 {
		t.Errorf("an idle ledger holds %d events and %d checkpoints, want 2 and 1", n, c)
	}
	// New activity wakes it up again.
	clock.Advance(time.Minute)
	if _, err := l.Append(t.Context(), buildSample(t, testDefaults(), clock, ActionUserCreate)); err != nil {
		t.Fatal(err)
	}
	clock.Advance(6 * time.Minute)
	if err := l.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	if c := len(mustCheckpoints(t, store)); c != 2 {
		t.Errorf("%d checkpoints after new activity, want 2", c)
	}
}

// R3-15: claims in privacy.redactions and privacy.escapes are checked against the text.
func TestR3_15ClaimsAreChecked(t *testing.T) {
	t.Parallel()
	good := r3Build(t, r3Builder(t).Message("x"))
	// A claim for text that is intact.
	e := good
	e.Privacy.Redactions = []Redaction{{Path: "message", Kind: "jwt"}}
	if Validate(e) == nil {
		t.Error("a redaction claim without a marker validated")
	}
	e = good
	e.Privacy.Escapes = []Escape{{Path: "message", Kind: escapeInvisible}}
	if Validate(e) == nil {
		t.Error("an escape claim without an escape validated")
	}
	// A marker nobody claimed.
	e = good
	e.Message = "see [REDACTED:pem-private-key] here"
	if Validate(e) == nil {
		t.Error("an unclaimed marker validated")
	}
	e.Privacy.Redactions = []Redaction{{Path: "message", Kind: "pem-private-key"}}
	if err := Validate(e); err != nil {
		t.Errorf("a claimed marker was refused: %v", err)
	}
	// A claim at the wrong path or kind.
	e.Privacy.Redactions = []Redaction{{Path: "status_detail", Kind: "pem-private-key"}}
	if Validate(e) == nil {
		t.Error("a claim at the wrong path validated")
	}
	e.Privacy.Redactions = []Redaction{{Path: "message", Kind: "jwt"}}
	if Validate(e) == nil {
		t.Error("a claim of the wrong kind validated")
	}
	// The reviewer's forged claims: dn and uid claims on intact fields.
	e = good
	e.Privacy.Redactions = []Redaction{{Path: "targets[0].dn", Kind: "jwt"}, {Path: "actor.uid", Kind: "pem-private-key"}}
	if Validate(e) == nil {
		t.Error("forged claims on intact fields validated")
	}
	// A target named like a marker builds, with the marker escaped and recorded.
	b := r3Builder(t)
	b.Target(Target{Type: TargetUser, UID: "t5", Name: "[REDACTED:pem-private-key]"})
	built := r3Build(t, b)
	n := len(built.Targets) - 1
	if got := built.Targets[n].Name; got != `[REDACTED\:pem-private-key]` {
		t.Errorf("name = %q", got)
	}
	if hasRedaction(built, fmt.Sprintf("targets[%d].name", n), "pem-private-key") || !hasEscape(built, fmt.Sprintf("targets[%d].name", n), escapeMarker) {
		t.Errorf("redactions %v escapes %v", built.Privacy.Redactions, built.Privacy.Escapes)
	}
	// Look-alikes are ordinary text, and are scanned.
	for _, in := range []string{
		"password=REDACTED:x;Winter2026!Q",
	} {
		got := r3Build(t, r3Builder(t).Message(in))
		if strings.Contains(got.Message, "Winter2026") {
			t.Errorf("%q kept the password: %q", in, got.Message)
		}
	}
	forged := map[string]any{ //nolint:gosec // G101: made-up values for the scanner
		"password": "[REDACTED:x] Winter2026!]", "other": "[REDACTED:jwt]"}
	got := r3Build(t, r3Builder(t).Change("blob", OpAdd, nil, forged))
	if raw, _ := json.Marshal(got.Changes[len(got.Changes)-1]); strings.Contains(string(raw), "Winter2026") || strings.Contains(string(raw), `"[REDACTED:jwt]"`) {
		t.Errorf("forged change value: %s", raw)
	}
	// The overflow entry is believed only on a full list.
	e = good
	e.Privacy.Redactions = []Redaction{{Path: "$", Kind: kindOverflow}}
	if Validate(e) == nil {
		t.Error("an overflow entry on a short list validated")
	}
}

// R3-17: AD CS template attributes keep their values; key material stays secret.
func TestR3_17ADCSAttributes(t *testing.T) {
	t.Parallel()
	for _, a := range []string{
		"pKIExtendedKeyUsage", "pKIKeyUsage", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag",
		"msPKI-Private-Key-Flag", "msPKI-Minimal-Key-Size", "keyUsage", "pKIDefaultKeySpec", "tokenGroups",
		"msPKI-RA-Signature", "msPKI-Template-Schema-Version",
	} {
		if CredentialLikeAttribute(a) {
			t.Errorf("%s is metadata and must keep its values", a)
		}
	}
	for _, a := range []string{"msPKI-DPAPIMasterKeys", "msPKI-CredentialRoamingTokens", "msPKI-AccountCredentials", "userPKCS12", "unicodePwd", "msPKI-Private-Key"} {
		if !CredentialLikeAttribute(a) {
			t.Errorf("%s holds key material and must stay secret", a)
		}
	}
	e := r3Build(t, r3Builder(t).Change("pKIExtendedKeyUsage", OpAdd, nil, "1.3.6.1.5.5.7.3.2").Change("msPKI-Certificate-Name-Flag", OpReplace, 0, 1))
	n := len(e.Changes)
	if e.Changes[n-2].Redacted || e.Changes[n-2].After != "1.3.6.1.5.5.7.3.2" || e.Changes[n-1].Redacted {
		t.Errorf("AD CS changes were redacted: %+v %+v", e.Changes[n-2], e.Changes[n-1])
	}
}

// Approvals compare IDs without invisible or control characters, so an
// approver cannot be told apart from the actor by decoration alone.
func TestR3_CanonicalIDIgnoresUnsafeCharacters(t *testing.T) {
	t.Parallel()
	for _, v := range []string{"u-admin\u200b", "\u202eu-admin", "u-ad\u00admin", "u-admin\n", `u-admin\u{200B}`, `\u{0009}u-admin`} {
		if CanonicalID(v) != CanonicalID("u-admin") {
			t.Errorf("CanonicalID(%q) = %q", v, CanonicalID(v))
		}
	}
	if CanonicalID(`u-admin\u{0041}`) == CanonicalID("u-admin") {
		t.Error("an escape of an ordinary letter is ordinary text")
	}
}

// Fuzz failure input d3966ac9dde6f235: a long run after an AWS keyword was cut at 40
// characters, and the marker's own text ("aws-secret-access-key") started a
// new match, so markers nested and a second pass changed the output.
func TestRedactStringLongRunsAndNestedMarkers(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"Aws sk " + strings.Repeat("0", 160),
		"aws secret " + strings.Repeat("A1", 200),
		"password=abc" + "[REDACTED:jwt]" + "def",
	} {
		for _, free := range []bool{true, false} {
			once, _ := RedactString(in, free)
			twice, _ := RedactString(once, free)
			if once != twice {
				t.Errorf("not idempotent: %q then %q", once, twice)
			}
			if strings.Count(once, "[REDACTED:") != strings.Count(once, "]") || strings.Contains(once, "[REDACTED:[") || strings.Contains(once, "000") || strings.Contains(once, "abc") {
				t.Errorf("RedactString(%.30q) = %q", in, once)
			}
			if fs := ScanSecrets(once); len(fs) != 0 {
				t.Errorf("still matches %s: %q", patternNames(fs), once)
			}
		}
	}
}

// R4-2: a plain change value over 4 KiB builds, truncated, with the hash of the full value.
func TestR4_2PlainLongChangeValueIsTruncated(t *testing.T) {
	t.Parallel()
	members := make([]any, 120)
	for i := range members {
		members[i] = fmt.Sprintf("CN=User %03d,OU=Staff,OU=Corp,DC=corp,DC=example", i)
	}
	for name, v := range map[string]any{
		"4097 bytes": strings.Repeat("a", 4097), "6000 bytes": strings.Repeat("b", 6000), "list": members,
		"map": map[string]any{"k": strings.Repeat("c", 6000)},
	} {
		e := r3Build(t, r3Builder(t).Change("member", OpAdd, nil, v))
		ch := e.Changes[len(e.Changes)-1]
		if !ch.Truncated || ch.AfterSHA256 == "" {
			t.Errorf("%s: truncated=%v sha=%q", name, ch.Truncated, ch.AfterSHA256)
		}
	}
}

// R4-3 and R4-5: detection sees through unsafe characters, raw or escaped, so
// nothing is refused and nothing is hidden.
func TestR4_3And5UnsafeCharactersDoNotHideOrBlock(t *testing.T) {
	t.Parallel()
	secret := "Hunter2xyz!"
	for _, c := range []struct {
		in       string
		redacted bool
	}{
		{"password=\n" + secret, true}, {"password=\x00" + secret, true}, {"pwd=\x10" + secret, true},
		{"secret=\u200b" + secret, true}, {"password=\u202e" + secret, true},
		{"pass\u00adword=" + secret, true}, {"password\u200b=" + secret, true},
		{"api_key=\u200bsk_" + "live_abcdef123456", true}, {"Bearer \u200b" + "abcdefghijklmnop1234", true},
		{"ldap error 49: pwd=\r\n", false}, {"bind failed: password=\x00\n", false}, {"secret=\u200b", false},
		{"CN=secret:\u200bx,OU=Staff,DC=corp", false},
	} {
		for name, set := range map[string]func(*Builder, string){
			"message": func(b *Builder, s string) { b.Message(s) },
			"status":  func(b *Builder, s string) { b.Outcome(StatusFailure, "E1", s) },
			"change":  func(b *Builder, s string) { b.Change("description", OpReplace, nil, s) },
		} {
			b := r3Builder(t)
			set(b, c.in)
			e, err := b.Build(NewManualClock(testEpoch))
			if err != nil {
				t.Errorf("%s %q refused: %v", name, c.in, err)
				continue
			}
			raw, _ := json.Marshal(e)
			for _, leak := range []string{"Hunter2", "sk_live", "abcdefghijklmnop"} {
				if strings.Contains(string(raw), leak) {
					t.Errorf("%s %q stored a secret: %s", name, c.in, raw)
				}
			}
			if c.redacted && len(e.Privacy.Redactions) == 0 {
				t.Errorf("%s %q: nothing redacted", name, c.in)
			}
			if err := Validate(e); err != nil {
				t.Errorf("%s %q: Validate: %v", name, c.in, err)
			}
		}
	}
	// Validate sees through escapes already written into a hand-built event.
	e := r3Build(t, r3Builder(t).Message("x"))
	e.Message = `pass\u{00AD}word=` + secret
	if Validate(e) == nil {
		t.Error("an escaped soft hyphen hid a password from Validate")
	}
}

// R4-10: the text of a marker never starts a match on what follows it, and
// text after a redacted key is kept.
func TestR4_10MarkerNeverStartsAMatch(t *testing.T) {
	t.Parallel()
	key := strings.Repeat("A", 20) + strings.Repeat("y", 20)
	in := "aws sk " + key + " " + strings.Repeat("q", 45) + " " + strings.Repeat("=", 80) + " tail"
	out, _ := RedactString(in, true)
	if out != "[REDACTED:aws-secret-access-key] "+strings.Repeat("q", 45)+" "+strings.Repeat("=", 80)+" tail" {
		t.Errorf("out = %q", out)
	}
	again, _ := RedactString(out, true)
	if again != out || len(ScanSecrets(out)) != 0 {
		t.Errorf("not stable: %q", again)
	}
	// The reviewer's fuzz residue, as a change value.
	resid := "aws sk AAAAAAAAAAAAAyyyyyyyyAAAAAAAAAAAAAAAAAAAAAyy" + strings.Repeat("=", 300) + " \ufffd " + strings.Repeat("=", 300) + "yyyy"
	e := r3Build(t, r3Builder(t).Change("blob", OpReplace, nil, resid))
	if a, _ := e.Changes[len(e.Changes)-1].After.(string); !strings.Contains(a, "=====") || strings.Contains(a, "AAAAAAAAAAAAAyy") {
		t.Errorf("after = %.120q", a)
	}
}

// R4-7: URLs with an empty user, and bare token=.
func TestR4_7EmptyUserURLAndBareToken(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"redis://:" + "Hunter2xyz@cache01:6379/0", "rediss://:" + "Hunter2xyz@cache01", "amqp://:" + "Hunter2xyz@mq01/",
		"call failed token=" + "Hunter2xyz", "refresh_token=" + "Hunter2xyz", "id_token=" + "Hunter2xyz",
	} {
		out, kinds := RedactString(in, false)
		if strings.Contains(out, "Hunter2") || len(kinds) == 0 {
			t.Errorf("%q -> %q", in, out)
		}
	}
	for _, in := range []string{"tokens=a,b", "token ring network", "see https://host/path:80/x"} {
		if out, _ := RedactString(in, true); out != in {
			t.Errorf("%q was changed to %q", in, out)
		}
	}
}

// Principle 7 as a property: whatever one text field holds, Build succeeds and
// Validate accepts the result.
func FuzzR4BuildNeverRefuses(f *testing.F) {
	seeds := []string{
		"plain", `\u{200B}`, "a\u200bb", `[REDACTED\:jwt]`, "[REDACTED:jwt]",
		"x[REDACTED:\u200bjwt]", strings.Repeat("\u200b", 400), strings.Repeat("\x00", 300),
		"pwd=" + strings.Repeat("a", 2040), strings.Repeat("ab ", 680) + "password=Hunter2xyz!",
		"CN=pwd=x,OU=Tier0,DC=corp,DC=example", "-----BEGIN " + "PRIVATE KEY-----",
		"\u202e\u2066\u2028\r\n\t", `\u{0041}\u{202E}`, "[REDACTED:" + strings.Repeat("a", 60) + "]",
		"password=\n", "pass\u00adword=Hunter2xyz!", "secret=\u200b", strings.Repeat("a", 6000),
	}
	for _, s := range seeds {
		f.Add(s, uint8(0))
		f.Add(s, uint8(3))
	}
	// Over the field limit on input (which >= 128): cut, never refused.
	f.Add(strings.Repeat("ab ", 500)+"password=Hunter2xyz!", uint8(128))
	f.Add(strings.Repeat("\x01", 1500), uint8(132))
	f.Add(strings.Repeat("\u200b", 700), uint8(129))
	f.Add(strings.Repeat("x", 1020)+"pwd=abc123def", uint8(128))
	// A cut that creates a match (R5-1): the key ID, the hash pair and the date.
	f.Add(strings.Repeat("y", maxMessageBytes-20)+"ASIA"+"ABCDEFGHIJKLMNOPQ rest", uint8(128))
	f.Add(strings.Repeat("y", maxMessageBytes-65)+strings.Repeat("a", 32)+":"+strings.Repeat("b", 33)+" rest", uint8(128))
	f.Add(strings.Repeat("y", maxMessageBytes-18)+"password: 2026-12-31T23:59:59Z more", uint8(128))
	f.Add(strings.Repeat("n", maxStringBytes-24)+"Basic dXNlcjpwYXNzd29yZA"+"xyz rest", uint8(1))
	f.Fuzz(func(t *testing.T, s string, which uint8) {
		s = cutRunes(s, 2048)
		if !utf8.ValidString(s) || strings.ContainsRune(s, utf8.RuneError) {
			t.Skip("invalid UTF-8 is a structure problem, not content")
		}
		if (which%6 == 0 || which%6 == 4) && which < 128 { // from 128 up the input may be over the limit
			s = cutRunes(s, 1024)
		}
		if (which%6 == 0 || which%6 == 4) && strings.TrimSpace(s) == "" {
			t.Skip("a blank message or status detail is a missing field, which is structure")
		}
		b := r3Builder(t)
		switch which % 6 {
		case 0:
			b.Message(s)
		case 1:
			b.Target(Target{Type: TargetUser, UID: "t2", Name: s, DN: "CN=x,DC=corp,DC=example"})
		case 2:
			b.Target(Target{Type: TargetUser, UID: "t2", Name: "n", DN: s})
		case 3:
			b.Change("description", OpReplace, s, s)
		case 4:
			b.Outcome(StatusFailure, "E1", s)
		case 5:
			b.Change("info", OpReplace, nil, map[string]any{s: s, "k": s})
		}
		e, err := b.Build(NewManualClock(testEpoch))
		if err != nil {
			if which%6 == 2 && strings.Contains(err.Error(), "dn") {
				return // a DN that does not parse is structure
			}
			t.Fatalf("Build refused content (case %d) %q: %v", which%6, s, err)
		}
		if err := Validate(e); err != nil {
			t.Fatalf("Validate refused a built event (case %d) %q: %v", which%6, s, err)
		}
	})
}

// Length of prose and display names is content: over-limit input is cut after
// redaction and escaping, recorded as "truncated", never inside a marker or an
// escape. Identifiers and DNs are structure and are still refused.
func TestOverLimitFreeTextIsCutNotRefused(t *testing.T) {
	t.Parallel()
	secret := "pw" + "d=Hunter2" + "xyz"
	inputs := map[string]string{
		"plain":             strings.Repeat("word ", 600),
		"secret at the cut": strings.Repeat("a", 1015) + " " + secret + " tail " + strings.Repeat("b", 500),
		"controls":          strings.Repeat("\x01", 1500),
		"invisible":         strings.Repeat("\u200b", 700),
		"mixed":             strings.Repeat("x\u202e", 600) + secret,
	}
	fields := map[string]struct {
		path string
		lim  int
		set  func(*Builder, string)
		get  func(Event) string
	}{
		"message":       {"message", maxMessageBytes, func(b *Builder, s string) { b.Message(s) }, func(e Event) string { return e.Message }},
		"status_detail": {"status_detail", maxStringBytes, func(b *Builder, s string) { b.Outcome(StatusFailure, "E1", s) }, func(e Event) string { return e.StatusDetail }},
		"actor.name": {"actor.name", maxStringBytes, func(b *Builder, s string) {
			b.Actor(Actor{Type: ActorUser, UID: "u-admin", Name: s, Auth: &ActorAuth{Method: "pw"}})
		}, func(e Event) string { return e.Actor.Name }},
		"target name": {"targets[1].name", maxStringBytes, func(b *Builder, s string) {
			b.Target(Target{Type: TargetUser, UID: "t2", Name: s, DN: "CN=a,DC=corp,DC=example"})
		}, func(e Event) string { return e.Targets[1].Name }},
	}
	for fname, f := range fields {
		for iname, in := range inputs {
			in := strings.Repeat(in, f.lim/len(in)+2) // over this field's limit
			b := r3Builder(t)
			f.set(b, in)
			e, err := b.Build(NewManualClock(testEpoch))
			if err != nil {
				t.Errorf("%s/%s: %d bytes refused: %v", fname, iname, len(in), err)
				continue
			}
			got := f.get(e)
			if len(got) > f.lim || !hasEscape(e, f.path, escapeTruncated) {
				t.Errorf("%s/%s: %d bytes stored, escapes %v", fname, iname, len(got), e.Privacy.Escapes)
			}
			if strings.Contains(got, "Hunter2") && f.path != "actor.name" && f.path != "targets[1].name" { // names take only self-delimiting patterns (R3-5)
				t.Errorf("%s/%s: a secret survived the cut", fname, iname)
			}
			// The cut is never inside a marker or an escape.
			if i := strings.LastIndex(got, "[REDACTED:"); i >= 0 && !strings.Contains(got[i:], "]") {
				t.Errorf("%s/%s: cut inside a marker: %q", fname, iname, got[len(got)-40:])
			}
			if i := strings.LastIndex(got, `\u{`); i >= 0 && !strings.Contains(got[i:], "}") {
				t.Errorf("%s/%s: cut inside an escape: %q", fname, iname, got[len(got)-40:])
			}
			if err := Validate(e); err != nil {
				t.Errorf("%s/%s: Validate: %v", fname, iname, err)
			}
		}
	}
	// The cut can fall exactly inside an escape or a marker: try every offset.
	for pad := range 20 {
		for _, filler := range []string{"\x01", " " + secret + " "} {
			in := strings.Repeat("a", maxMessageBytes-pad-3) + strings.Repeat(filler, 10)
			e, err := r3Builder(t).Message(in).Build(NewManualClock(testEpoch))
			if err != nil {
				t.Fatalf("pad %d: %v", pad, err)
			}
			if err := Validate(e); err != nil {
				t.Errorf("pad %d: %v", pad, err)
			}
		}
	}
	// Identifiers and DNs stay structural.
	long := strings.Repeat("a", maxStringBytes+1)
	b := r3Builder(t)
	b.Target(Target{Type: TargetUser, UID: long, Name: "n", DN: "CN=a,DC=corp,DC=example"})
	if _, err := b.Build(NewManualClock(testEpoch)); err == nil {
		t.Error("a UID over the limit was accepted")
	}
	b = r3Builder(t)
	b.Target(Target{Type: TargetUser, UID: "t2", Name: "n", DN: "CN=" + long + ",DC=corp,DC=example"})
	if _, err := b.Build(NewManualClock(testEpoch)); err == nil {
		t.Error("a DN over the limit was accepted")
	}
}

// R5-1: a cut can create a match the whole text did not have; the cut text is
// scanned again, so Build redacts it instead of Validate refusing it.
func TestR5_1CutTextIsScannedAgain(t *testing.T) {
	t.Parallel()
	tails := []string{
		"ASIA" + "ABCDEFGHIJKLMNOPQ" + " rest of the sentence",
		strings.Repeat("a", 32) + ":" + strings.Repeat("b", 33) + " rest",
		"nt hash " + strings.Repeat("c", 33) + " rest",
		"password: 2026-12-31T23:59:59Z and more",
		"pwd=,CN=Foo,OU=Staff more",
		"secret: P90D more",
		"max pwd age: 42.00:00:00 more",
		"Bearer abcdefghijklmnop more",
		"AKIAABCDEFGHIJKLMNOPQRSTUV more",
		"lm hash " + strings.Repeat("a", 40) + " more",
		strings.Repeat("0", 32) + ":" + strings.Repeat("f", 40) + " more",
		"aws sk " + strings.Repeat("A", 39) + "-more",
	}
	fields := map[string]func(*Builder, string){
		"message":       func(b *Builder, s string) { b.Message(s) },
		"status_detail": func(b *Builder, s string) { b.Outcome(StatusFailure, "E1", s) },
		"justification": func(b *Builder, s string) {
			a := b.authz
			a.Justification = s
			b.Authz(a)
		},
	}
	for fname, set := range fields {
		for _, tail := range tails {
			for k := 1; k < len(tail); k += 3 {
				b := r3Builder(t)
				set(b, strings.Repeat("y", limitForField(fname)-k)+tail)
				e, err := b.Build(NewManualClock(testEpoch))
				if err != nil {
					t.Fatalf("%s: cut keeping %q refused: %v", fname, tail[:k], err)
				}
				if err := Validate(e); err != nil {
					t.Fatalf("%s: %v", fname, err)
				}
			}
		}
	}
	// A display name: a Basic token that decodes only after the cut.
	tok := "dXNlcjpwYXNzd29yZA"
	for pad := range 4 {
		name := strings.Repeat("n", maxStringBytes-len("Basic ")-len(tok)-pad) + "Basic " + tok + "xyz rest"
		b := r3Builder(t)
		b.Target(Target{Type: TargetUser, UID: "t2", Name: name, DN: "CN=x,DC=corp,DC=example"})
		if _, err := b.Build(NewManualClock(testEpoch)); err != nil {
			t.Errorf("name, pad %d: %v", pad, err)
		}
	}
}

func limitForField(name string) int {
	switch name {
	case "message":
		return maxMessageBytes
	case "justification":
		return maxJustifyBytes
	}
	return maxStringBytes
}

// R5-2: characters that print as nothing are looked through when detecting a
// keyword. Those Build escapes are escaped; the joiners and variation selectors
// stay literal in the text.
func TestR5_2InvisibleCharactersDoNotHideKeywords(t *testing.T) {
	t.Parallel()
	escaped := []rune{0x034f, 0x115f, 0x1160, 0x3164, 0xffa0, 0x2800, 0x180b, 0x180d}
	literal := []rune{0x200c, 0x200d, 0xfe0f, 0xfe00, 0xe0100}
	for _, r := range append(append([]rune{}, escaped...), literal...) {
		in := "reset done; pass" + string(r) + "word=Sup3rS3cretValue9 for svc"
		e := r3Build(t, r3Builder(t).Message(in))
		if strings.Contains(e.Message, "Sup3rS3cret") {
			t.Errorf("U+%04X hid the keyword: %q", r, e.Message)
		}
		isEscaped := !strings.ContainsRune(e.Message, r)
		wantEscaped := false
		for _, x := range escaped {
			wantEscaped = wantEscaped || x == r
		}
		if isEscaped != wantEscaped {
			t.Errorf("U+%04X: escaped=%v want %v (%q)", r, isEscaped, wantEscaped, e.Message)
		}
		raw := e
		raw.Message = in
		if Validate(raw) == nil && wantEscaped {
			t.Errorf("U+%04X accepted raw in a hand-built message", r)
		}
	}
	// An emoji with its presentation selector is left alone.
	if e := r3Build(t, r3Builder(t).Message("heart \u2764\ufe0f ok")); e.Message != "heart \u2764\ufe0f ok" || len(e.Privacy.Escapes) != 0 {
		t.Errorf("emoji changed: %q %v", e.Message, e.Privacy.Escapes)
	}
}

// R5-3: any name that ends in "token" is a credential keyword.
func TestR5_3CompoundTokenNames(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"AWS_SESSION_TOKEN=FwoGZXIvYXdzEXAMPLE0123456789", "VAULT_TOKEN=hvs.CAESIEXAMPLE0123", "session_token=EXAMPLE0123456789",
		"NPM_TOKEN=npm_EXAMPLE0123", "x-token=EXAMPLE0123456789", "apitoken=EXAMPLE0123456789", "csrf_token: Ex4mpleVal" + "ue0123",
		"refresh_token=EXAMPLE0123456789",
	} {
		out, kinds := RedactString(in, true)
		if len(kinds) == 0 || strings.Contains(out, "EXAMPLE0123") || strings.Contains(out, "Ex4mple") {
			t.Errorf("%q -> %q", in, out)
		}
	}
	plain := "abcdefgh" + "1234" // assembled at run time so secret scanners do not flag the source
	for _, in := range []string{"tokens=" + plain, "tokenizer=" + plain, "token ring", "tokens: abc"} {
		if out, _ := RedactString(in, true); out != in {
			t.Errorf("%q changed to %q", in, out)
		}
	}
}

// R5-4: free text is cut to a bound before it is read, so work does not grow
// with an input whose stored size is fixed.
func TestR5_4FreeTextInputIsBounded(t *testing.T) {
	t.Parallel()
	for name, unit := range map[string]string{"kv": "pwd=a ", "phrase": "the password is x ", "plain": "a", "zwsp": "\u200b"} {
		// Compare an 8 MiB input with a 64 KiB one rather than against a wall-clock
		// limit, so the check holds on a loaded machine and under -race. Unbounded
		// work would make the large input about 128 times slower.
		build := func(size int) time.Duration {
			in := strings.Repeat(unit, size/len(unit))
			start := time.Now()
			e, err := r3Builder(t).Message(in).Build(NewManualClock(testEpoch))
			d := time.Since(start)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if len(e.Message) > maxMessageBytes {
				t.Errorf("%s: %d bytes stored", name, len(e.Message))
			}
			return d
		}
		small, large := build(64<<10), build(8<<20)
		if large > 16*small+250*time.Millisecond {
			t.Errorf("%s: 8 MiB took %v against %v for 64 KiB", name, large, small)
		}
	}
	// A secret longer than the bound that shrinks to a marker is still redacted.
	e := r3Build(t, r3Builder(t).Message("pwd="+strings.Repeat("Ab1", 3000)))
	if strings.Contains(e.Message, "Ab1Ab1") {
		t.Errorf("message = %.80q", e.Message)
	}
}

// Bounding free text before conversion must not change the caller's event:
// the targets and approvals slices are copied before their names are cut.
func TestBoundFreeTextLeavesCallerEventAlone(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("n", 20000)
	e := Event{Message: long, Targets: []Target{{Name: long}}}
	e.Authorization.Approvals = []Approval{{Name: long}}
	got := boundFreeText(e)
	if len(got.Message) >= len(long) || len(got.Targets[0].Name) >= len(long) || len(got.Authorization.Approvals[0].Name) >= len(long) {
		t.Fatalf("not bounded: %d %d %d", len(got.Message), len(got.Targets[0].Name), len(got.Authorization.Approvals[0].Name))
	}
	if len(e.Targets[0].Name) != len(long) || len(e.Authorization.Approvals[0].Name) != len(long) {
		t.Fatal("caller's slices were changed")
	}
}
