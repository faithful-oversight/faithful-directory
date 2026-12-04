// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func fsPaths(tb testing.TB) (events, cps string) {
	tb.Helper()
	dir := tb.TempDir()
	return filepath.Join(dir, "events.jsonl"), filepath.Join(dir, "checkpoints.jsonl")
}

func fileLedger(tb testing.TB, ev, cp string, clock *ManualClock, every uint64) (*Ledger, *FileStore) {
	tb.Helper()
	st, err := OpenFileStore(ev, cp)
	if err != nil {
		tb.Fatal(err)
	}
	l, err := Open(tb.Context(), Config{
		Store: st, Clock: clock, Signer: testSigner(tb, "k1"), Pseudonymizer: testPseudonymizer(tb),
		CheckpointEvery: every, Entropy: &seqReader{n: 1 << 42},
	})
	if err != nil {
		_ = st.Close()
		tb.Fatal(err)
	}
	return l, st
}

func readFileT(tb testing.TB, p string) []byte {
	tb.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func appendBytes(tb testing.TB, p string, b []byte) {
	tb.Helper()
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := f.Write(b); err != nil {
		tb.Fatal(err)
	}
	if err := f.Close(); err != nil {
		tb.Fatal(err)
	}
}

func TestFileStoreRoundTrip(t *testing.T) {
	t.Parallel()
	ev, cp := fsPaths(t)
	clock := NewManualClock(testEpoch)
	l, st := fileLedger(t, ev, cp, clock, 3)
	events := fillLedger(t, l, clock, 7)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	for _, p := range []string{ev, cp} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v, want 0600", p, fi.Mode().Perm())
		}
	}
	// The files are plain JSON Lines the standalone reader accepts.
	gotE, err := ReadEventsJSONL(bytes.NewReader(readFileT(t, ev)))
	if err != nil || len(gotE) != 7 {
		t.Fatalf("%v %d", err, len(gotE))
	}
	gotC, err := ReadCheckpointsJSONL(bytes.NewReader(readFileT(t, cp)))
	if err != nil || len(gotC) != 2 {
		t.Fatalf("%v %d", err, len(gotC))
	}
	res, _ := Verify(t.Context(), gotE, gotC, verifyOpts(t))
	if !res.OK {
		t.Fatalf("%s", res.Failure)
	}
	if gotE[6].Integrity.Hash != events[6].Integrity.Hash {
		t.Error("stored event differs from the returned one")
	}
	if bytes.Count(readFileT(t, ev), []byte("\n")) != 7 {
		t.Error("expected one line per event")
	}
	// Reopen and continue the chain.
	l2, st2 := fileLedger(t, ev, cp, clock, 3)
	defer func() { _ = st2.Close() }()
	if l2.Head().Seq != 7 {
		t.Fatalf("reopened at seq %d", l2.Head().Seq)
	}
	fillLedger(t, l2, clock, 2)
	if l2.Head().Seq != 9 {
		t.Error("did not continue")
	}
}

func TestFileStoreLocking(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("advisory locks are unix-only")
	}
	ev, cp := fsPaths(t)
	st, err := OpenFileStore(ev, cp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileStore(ev, cp); !errors.Is(err, ErrLocked) {
		t.Errorf("second writer: %v", err)
	}
	if _, err := RepairTruncatedTail(ev); !errors.Is(err, ErrLocked) {
		t.Errorf("repair while open: %v", err)
	}
	_ = st.Close()
	st2, err := OpenFileStore(ev, cp)
	if err != nil {
		t.Fatalf("lock not released by Close: %v", err)
	}
	_ = st2.Close()
}

func TestFileStoreOpenErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	good := filepath.Join(dir, "a.jsonl")
	for name, paths := range map[string][2]string{
		"empty events":   {"", good},
		"empty cps":      {good, ""},
		"same path":      {good, good},
		"missing dir":    {filepath.Join(dir, "no", "such", "a"), filepath.Join(dir, "b")},
		"missing cp dir": {filepath.Join(dir, "c"), filepath.Join(dir, "no", "such", "b")},
		"directory":      {dir, filepath.Join(dir, "b")},
	} {
		if st, err := OpenFileStore(paths[0], paths[1]); err == nil {
			_ = st.Close()
			t.Errorf("%s: accepted", name)
		}
	}
	// A failed open must not leave the first file locked.
	if runtime.GOOS != "windows" {
		p := filepath.Join(dir, "c")
		if st, err := OpenFileStore(p, filepath.Join(dir, "no", "such", "b")); err == nil {
			_ = st.Close()
		}
		st, err := OpenFileStore(p, filepath.Join(dir, "d"))
		if err != nil {
			t.Fatalf("lock leaked by failed open: %v", err)
		}
		_ = st.Close()
	}
}

func TestFileStoreTruncatedTail(t *testing.T) {
	t.Parallel()
	for _, which := range []string{"events", "checkpoints"} {
		t.Run(which, func(t *testing.T) {
			t.Parallel()
			ev, cp := fsPaths(t)
			clock := NewManualClock(testEpoch)
			l, st := fileLedger(t, ev, cp, clock, 2)
			fillLedger(t, l, clock, 5)
			_ = st.Close()
			target := ev
			if which == "checkpoints" {
				target = cp
			}
			whole := readFileT(t, target)
			lines := bytes.SplitAfter(bytes.TrimSuffix(whole, []byte("\n")), []byte("\n"))
			last := lines[len(lines)-1]
			// A crash mid-append: half of one more record, no newline.
			appendBytes(t, target, last[:len(last)/2])

			if _, err := OpenFileStore(ev, cp); !errors.Is(err, ErrTruncated) {
				t.Fatalf("truncated %s accepted: %v", which, err)
			}
			if _, err := ReadEventsJSONL(bytes.NewReader(readFileT(t, ev))); which == "events" && !errors.Is(err, ErrTruncated) {
				t.Errorf("reader accepted truncated events: %v", err)
			}
			// The same damage to a file that is the entire last record, cut mid-line.
			n, err := RepairTruncatedTail(target)
			if err != nil || n != int64(len(last)/2) {
				t.Fatalf("repair removed %d bytes (%v), want %d", n, err, len(last)/2)
			}
			if !bytes.Equal(readFileT(t, target), whole) {
				t.Fatal("repair altered complete records")
			}
			l2, st2 := fileLedger(t, ev, cp, clock, 2)
			defer func() { _ = st2.Close() }()
			if l2.Head().Seq != 5 {
				t.Errorf("head after repair: %d", l2.Head().Seq)
			}
			fillLedger(t, l2, clock, 1)
		})
	}
}

func TestFileStoreCutThroughWholeFirstRecord(t *testing.T) {
	t.Parallel()
	ev, cp := fsPaths(t)
	if err := os.WriteFile(ev, []byte(`{"schema":"fd.audit.v1","ev`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileStore(ev, cp); !errors.Is(err, ErrTruncated) {
		t.Fatalf("%v", err)
	}
	n, err := RepairTruncatedTail(ev)
	if err != nil || n == 0 {
		t.Fatalf("%d %v", n, err)
	}
	if len(readFileT(t, ev)) != 0 {
		t.Error("file should be empty after repair")
	}
	if n, err := RepairTruncatedTail(ev); err != nil || n != 0 {
		t.Errorf("repair on an intact file: %d %v", n, err)
	}
	if _, err := RepairTruncatedTail(filepath.Join(filepath.Dir(ev), "missing")); err == nil {
		t.Error("repair of a missing file succeeded")
	}
}

func TestFileLedgerRefusesDamagedFiles(t *testing.T) {
	t.Parallel()
	build := func(t *testing.T) (ev, cp string, clock *ManualClock) {
		t.Helper()
		ev, cp = fsPaths(t)
		clock = NewManualClock(testEpoch)
		l, st := fileLedger(t, ev, cp, clock, 2)
		fillLedger(t, l, clock, 5)
		_ = st.Close()
		return
	}
	open := func(ev, cp string) error {
		st, err := OpenFileStore(ev, cp)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()
		_, err = Open(t.Context(), Config{Store: st, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t)})
		return err
	}
	edit := func(t *testing.T, p string, f func(lines []string) []string) {
		t.Helper()
		lines := strings.SplitAfter(string(readFileT(t, p)), "\n")
		lines = lines[:len(lines)-1]
		if err := os.WriteFile(p, []byte(strings.Join(f(lines), "")), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("edited field", func(t *testing.T) {
		t.Parallel()
		ev, cp, _ := build(t)
		edit(t, ev, func(l []string) []string {
			l[2] = strings.Replace(l[2], "Sample event", "Edited event", 1)
			return l
		})
		if err := open(ev, cp); !errors.Is(err, ErrChainInvalid) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("deleted line", func(t *testing.T) {
		t.Parallel()
		ev, cp, _ := build(t)
		edit(t, ev, func(l []string) []string { return append(l[:1:1], l[2:]...) })
		if err := open(ev, cp); !errors.Is(err, ErrChainInvalid) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("truncated beyond a checkpoint", func(t *testing.T) {
		t.Parallel()
		ev, cp, _ := build(t)
		edit(t, ev, func(l []string) []string { return l[:3] })
		if err := open(ev, cp); !errors.Is(err, ErrChainInvalid) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("deleted checkpoint file contents", func(t *testing.T) {
		t.Parallel()
		ev, cp, _ := build(t)
		if err := os.WriteFile(cp, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := open(ev, cp); !errors.Is(err, ErrChainInvalid) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("not json", func(t *testing.T) {
		t.Parallel()
		ev, cp, _ := build(t)
		edit(t, ev, func(l []string) []string { l[1] = "this is not json\n"; return l })
		if err := open(ev, cp); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("blank line", func(t *testing.T) {
		t.Parallel()
		ev, cp, _ := build(t)
		edit(t, ev, func(l []string) []string { return append(l[:2:2], append([]string{"\n"}, l[2:]...)...) })
		if err := open(ev, cp); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("unknown field", func(t *testing.T) {
		t.Parallel()
		ev, cp, _ := build(t)
		edit(t, ev, func(l []string) []string {
			l[1] = strings.Replace(l[1], `{"schema"`, `{"extra":1,"schema"`, 1)
			return l
		})
		if err := open(ev, cp); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("duplicate key", func(t *testing.T) {
		t.Parallel()
		ev, cp, _ := build(t)
		edit(t, ev, func(l []string) []string {
			l[1] = strings.Replace(l[1], `{"schema":"fd.audit.v1",`, `{"schema":"fd.audit.v1","schema":"fd.audit.v1",`, 1)
			return l
		})
		if err := open(ev, cp); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("corrupt checkpoint line", func(t *testing.T) {
		t.Parallel()
		ev, cp, _ := build(t)
		edit(t, cp, func(l []string) []string { l[0] = "{}x\n"; return l })
		if err := open(ev, cp); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("intact", func(t *testing.T) {
		t.Parallel()
		ev, cp, _ := build(t)
		if err := open(ev, cp); err != nil {
			t.Fatalf("%v", err)
		}
	})
}

func TestFileStoreWriteFailureFailsClosed(t *testing.T) {
	t.Parallel()
	ev, cp := fsPaths(t)
	clock := NewManualClock(testEpoch)
	l, st := fileLedger(t, ev, cp, clock, 0)
	defer func() { _ = st.Close() }()
	fillLedger(t, l, clock, 2)
	// Simulate the disk failing: the descriptor goes bad under the store.
	_ = st.events.Close()
	e := buildSample(t, testDefaults(), clock, ActionUserCreate)
	if _, err := l.Append(t.Context(), e); !errors.Is(err, ErrPersist) {
		t.Fatalf("write failure not surfaced: %v", err)
	}
	if _, err := l.Append(t.Context(), e); !errors.Is(err, ErrLedgerFailed) {
		t.Fatalf("ledger kept accepting events: %v", err)
	}
	if err := st.AppendCheckpoint(t.Context(), Checkpoint{}); err == nil {
		t.Error("store accepted a write after a failure")
	}
	if l.Head().Seq != 2 {
		t.Errorf("head advanced to %d", l.Head().Seq)
	}
}

func TestFileStoreClosedAndCanceled(t *testing.T) {
	t.Parallel()
	ev, cp := fsPaths(t)
	st, err := OpenFileStore(ev, cp)
	if err != nil {
		t.Fatal(err)
	}
	e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionUserCreate)
	cctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := st.AppendEvent(cctx, e); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled append: %v", err)
	}
	if err := st.AppendEvent(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendCheckpoint(t.Context(), Checkpoint{Schema: SchemaCheckpointV1}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReadEvents(cctx, func(Event) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled read: %v", err)
	}
	boom := errors.New("stop")
	if err := st.ReadEvents(t.Context(), func(Event) error { return boom }); !errors.Is(err, boom) {
		t.Errorf("callback error: %v", err)
	}
	if err := st.ReadCheckpoints(t.Context(), func(Checkpoint) error { return boom }); !errors.Is(err, boom) {
		t.Errorf("callback error: %v", err)
	}
	if err := st.ReadCheckpoints(cctx, func(Checkpoint) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled read: %v", err)
	}
	// A record that does not marshal is refused before any byte is written.
	bad := e
	bad.Changes = []Change{{Attribute: "a", Operation: OpAdd, After: make(chan int)}}
	if err := st.AppendEvent(t.Context(), bad); err == nil {
		t.Error("unserializable event written")
	}
	_ = st.Close()
	if err := st.AppendEvent(t.Context(), e); !errors.Is(err, ErrClosed) {
		t.Errorf("append after close: %v", err)
	}
	if err := st.ReadEvents(t.Context(), func(Event) error { return nil }); !errors.Is(err, ErrClosed) {
		t.Errorf("read after close: %v", err)
	}
}

// TestFileStoreMissingFileIsReadError checks that a missing events file is a
// read error, never an empty ledger. The portable case points a fresh store's
// events path at a file that does not exist, so it needs no deletion of an open
// file. Where the platform allows removing an open file (every Unix), the file
// is also removed from under a live store, and that removal must succeed.
func TestFileStoreMissingFileIsReadError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	st, err := OpenFileStore(filepath.Join(dir, "events.jsonl"), filepath.Join(dir, "checkpoints.jsonl"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	st.mu.Lock()
	st.eventsPath = filepath.Join(dir, "absent.jsonl")
	st.mu.Unlock()
	if err := st.ReadEvents(t.Context(), func(Event) error { return nil }); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("read of a missing events file: %v, want an error wrapping os.ErrNotExist", err)
	}

	if runtime.GOOS == "windows" {
		return // Windows refuses to remove a file that the store holds open.
	}
	dir2 := t.TempDir()
	st2, err := OpenFileStore(filepath.Join(dir2, "events.jsonl"), filepath.Join(dir2, "checkpoints.jsonl"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	if err := os.Remove(st2.eventsPath); err != nil {
		t.Fatalf("remove the events file under a live store: %v", err)
	}
	if err := st2.ReadEvents(t.Context(), func(Event) error { return nil }); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("read after the file was removed: %v, want an error wrapping os.ErrNotExist", err)
	}
}

func TestScanJSONL(t *testing.T) {
	t.Parallel()
	collect := func(in string) ([]string, error) {
		var got []string
		err := scanJSONL(strings.NewReader(in), func(_ int, raw []byte) error { got = append(got, string(raw)); return nil })
		return got, err
	}
	if got, err := collect("a\nb\n"); err != nil || len(got) != 2 || got[1] != "b" {
		t.Errorf("%v %v", got, err)
	}
	if got, err := collect(""); err != nil || len(got) != 0 {
		t.Errorf("%v %v", got, err)
	}
	if _, err := collect("a\nb"); !errors.Is(err, ErrTruncated) {
		t.Errorf("no final newline: %v", err)
	}
	if _, err := collect("a\n\nb\n"); !errors.Is(err, ErrCorrupt) {
		t.Errorf("blank line: %v", err)
	}
	if _, err := collect("a\n   \nb\n"); !errors.Is(err, ErrCorrupt) {
		t.Errorf("whitespace line: %v", err)
	}
	// A line longer than the reader's buffer but within the limit is fine.
	long := strings.Repeat("x", 200_000)
	if got, err := collect(long + "\n"); err != nil || len(got) != 1 || len(got[0]) != len(long) {
		t.Errorf("long line: %v", err)
	}
	// One beyond the limit is refused rather than buffered.
	huge := strings.Repeat("x", maxRecordBytes+1)
	if _, err := collect(huge + "\n"); !errors.Is(err, ErrCorrupt) {
		t.Errorf("huge line: %v", err)
	}
	if _, err := collect(huge); !errors.Is(err, ErrCorrupt) {
		t.Errorf("huge unterminated line: %v", err)
	}
	// Callback errors carry the line number; reader errors pass through.
	boom := errors.New("boom")
	err := scanJSONL(strings.NewReader("a\nb\n"), func(line int, _ []byte) error {
		if line == 2 {
			return boom
		}
		return nil
	})
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("%v", err)
	}
	if err := scanJSONL(io.MultiReader(strings.NewReader("a\n"), errReader{}), func(int, []byte) error { return nil }); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("reader error: %v", err)
	}
}

func TestReadJSONLParseErrors(t *testing.T) {
	t.Parallel()
	// An empty object is not what this package writes: required fields are missing.
	if _, err := ReadEventsJSONL(strings.NewReader("{}\n")); !errors.Is(err, ErrCorrupt) {
		t.Errorf("empty object: %v", err)
	}
	if _, err := ReadEventsJSONL(strings.NewReader("[1]\n")); !errors.Is(err, ErrCorrupt) {
		t.Errorf("%v", err)
	}
	if _, err := ReadCheckpointsJSONL(strings.NewReader("[1]\n")); !errors.Is(err, ErrCorrupt) {
		t.Errorf("%v", err)
	}
	cp := `{"schema":"fd.audit.checkpoint.v1","checkpoint_id":"","seq":0,"hash":"","time":"0001-01-01T00:00:00Z","key_id":"","alg":"","signature":""}`
	if cps, err := ReadCheckpointsJSONL(strings.NewReader(cp + "\n")); err != nil || len(cps) != 1 {
		t.Errorf("checkpoint as written: %v", err)
	}
	if _, err := ReadCheckpointsJSONL(strings.NewReader(cp + "\n{")); !errors.Is(err, ErrTruncated) {
		t.Errorf("%v", err)
	}
	if _, err := ParseEvent([]byte(`{} {}`)); !errors.Is(err, ErrCorrupt) {
		t.Errorf("trailing data: %v", err)
	}
	if _, err := ParseCheckpoint([]byte(`{"seq":-1}`)); !errors.Is(err, ErrCorrupt) {
		t.Errorf("negative seq: %v", err)
	}
	if _, err := ParseEvent([]byte(`{"schema":"x","schema":"y"}`)); !errors.Is(err, ErrCorrupt) {
		t.Errorf("duplicate key: %v", err)
	}
}

func TestScanEventsJSONL(t *testing.T) {
	t.Parallel()
	l, store, clock := newTestLedger(t, 0)
	fillLedger(t, l, clock, 3)
	var buf bytes.Buffer
	for _, e := range mustEvents(t, store) {
		raw, _ := json.Marshal(e)
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	var seqs []uint64
	err := ScanEventsJSONL(bytes.NewReader(buf.Bytes()), func(e Event) error { seqs = append(seqs, e.Integrity.Seq); return nil })
	if err != nil || len(seqs) != 3 || seqs[2] != 3 {
		t.Fatalf("%v %v", err, seqs)
	}
	stop := errors.New("stop")
	n := 0
	err = ScanEventsJSONL(bytes.NewReader(buf.Bytes()), func(Event) error {
		n++
		if n == 2 {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || n != 2 {
		t.Errorf("%v after %d", err, n)
	}
	if err := ScanEventsJSONL(strings.NewReader("[1]\n"), func(Event) error { return nil }); !errors.Is(err, ErrCorrupt) {
		t.Errorf("%v", err)
	}
}

// TestParseRequiresTheWrittenForm covers the strict round trip: every way of
// putting content in a stored line that is not part of the hashed form is
// refused.
func TestParseRequiresTheWrittenForm(t *testing.T) {
	t.Parallel()
	e := personalEvent(t)
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEvent(raw); err != nil {
		t.Fatalf("the event as written must parse: %v", err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	remarshal := func(m map[string]json.RawMessage) []byte {
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cases := map[string]func(m map[string]json.RawMessage){
		"key spelled in another case": func(m map[string]json.RawMessage) { m["Message"] = m["message"]; delete(m, "message") },
		"required field omitted":      func(m map[string]json.RawMessage) { delete(m, "targets") },
		"unknown field":               func(m map[string]json.RawMessage) { m["extra"] = json.RawMessage(`1`) },
		"omittable field set empty":   func(m map[string]json.RawMessage) { m["status_code"] = json.RawMessage(`""`) },
	}
	for name, mutate := range cases {
		c := map[string]json.RawMessage{}
		maps.Copy(c, m)
		mutate(c)
		if _, err := ParseEvent(remarshal(c)); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
	// Whitespace and key order do not matter: only the content does.
	var indented bytes.Buffer
	if err := json.Indent(&indented, raw, "", "  "); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEvent(indented.Bytes()); err != nil {
		t.Errorf("indented form rejected: %v", err)
	}
}
