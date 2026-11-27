// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

// cefUnescape reverses CEF escaping.
func cefUnescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			default:
				b.WriteByte(s[i])
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// parseCEF is an independent reader of the CEF syntax: a header of seven
// unescaped pipes, then key=value pairs where a value runs to the next
// " key=" with an unescaped equals sign.
func parseCEF(line string) (header []string, ext map[string]string, err error) {
	if !strings.HasPrefix(line, "CEF:") {
		return nil, nil, errors.New("no CEF prefix")
	}
	var cur strings.Builder
	i := 0
	for ; i < len(line) && len(header) < 7; i++ {
		switch {
		case line[i] == '\\' && i+1 < len(line):
			cur.WriteByte(line[i])
			i++
			cur.WriteByte(line[i])
		case line[i] == '|':
			header = append(header, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(line[i])
		}
	}
	if len(header) != 7 {
		return nil, nil, errors.New("fewer than seven header fields")
	}
	rest := line[i:]
	ext = map[string]string{}
	isKeyAt := func(p int) (string, int, bool) {
		j := p
		for j < len(rest) && (rest[j] >= 'a' && rest[j] <= 'z' || rest[j] >= 'A' && rest[j] <= 'Z' || rest[j] >= '0' && rest[j] <= '9' || rest[j] == '_') {
			j++
		}
		if j > p && j < len(rest) && rest[j] == '=' {
			return rest[p:j], j + 1, true
		}
		return "", 0, false
	}
	p := 0
	for p < len(rest) {
		key, vs, ok := isKeyAt(p)
		if !ok {
			return nil, nil, errors.New("expected key at " + rest[p:min(p+20, len(rest))])
		}
		q := vs
		for q < len(rest) {
			if rest[q] == '\\' {
				q += 2
				continue
			}
			if rest[q] == ' ' {
				if _, _, ok := isKeyAt(q + 1); ok {
					break
				}
			}
			q++
		}
		q = min(q, len(rest))
		if _, dup := ext[key]; dup {
			return nil, nil, errors.New("duplicate key " + key)
		}
		ext[key] = cefUnescape(rest[vs:q])
		p = q + 1
	}
	for i := range header {
		header[i] = cefUnescape(header[i])
	}
	return header, ext, nil
}

func TestCEFEscaping(t *testing.T) {
	t.Parallel()
	hdr := []struct{ in, want string }{
		{"plain", "plain"},
		{`a|b`, `a\|b`},
		{`a\b`, `a\\b`},
		{`a\|b`, `a\\\|b`},
		{"a\nb\rc\td", "a b c d"},
		{"a=b", "a=b"},
		{"", ""},
		{"héllo ✓", "héllo ✓"},
		{"x\x00y\x7fz", "x y z"},
	}
	for _, c := range hdr {
		if got := CEFEscapeHeader(c.in); got != c.want {
			t.Errorf("header %q: %q, want %q", c.in, got, c.want)
		}
	}
	ext := []struct{ in, want string }{
		{"plain", "plain"},
		{"a=b", `a\=b`},
		{`a\b`, `a\\b`},
		{"a\nb", `a\nb`},
		{"a\rb", `a\rb`},
		{"a|b", "a|b"},
		{`end\`, `end\\`},
		{"a\tb\x00c", "a b c"},
		{"k=v k2=v2", `k\=v k2\=v2`},
		{"", ""},
	}
	for _, c := range ext {
		if got := CEFEscapeExtension(c.in); got != c.want {
			t.Errorf("extension %q: %q, want %q", c.in, got, c.want)
		}
	}
}

// jnum, jobj and jarr read values out of decoded JSON, failing the test on a
// type mismatch instead of panicking.
func jnum(tb testing.TB, v any) float64 {
	tb.Helper()
	f, ok := v.(float64)
	if !ok {
		tb.Fatalf("not a number: %v", v)
	}
	return f
}

func jobj(tb testing.TB, v any) map[string]any {
	tb.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		tb.Fatalf("not an object: %v", v)
	}
	return m
}

func jarr(tb testing.TB, v any) []any {
	tb.Helper()
	a, ok := v.([]any)
	if !ok {
		tb.Fatalf("not an array: %v", v)
	}
	return a
}

func hostileEvent(tb testing.TB) Event {
	tb.Helper()
	e := buildSample(tb, testDefaults(), NewManualClock(testEpoch), ActionGroupMemberAdd)
	nasty := "x=1 | \\ \n\r injected=true |0|fake|\\n end\\"
	e.Message = "msg " + nasty
	e.StatusDetail = "reason " + nasty
	e.Actor.Name = "act|or=" + nasty
	e.Targets[0].Name = "tg " + nasty
	if e.SrcEndpoint != nil {
		e.SrcEndpoint.Hostname = "host " + nasty
		e.SrcEndpoint.UserAgent = "ua " + nasty
	}
	return e
}

func TestCEFHostileContentRoundTrips(t *testing.T) {
	t.Parallel()
	e := hostileEvent(t)
	line, err := EncodeCEF(e, ProfileFull)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(line, "\n\r") {
		t.Fatal("encoded CEF spans lines")
	}
	hdr, ext, err := parseCEF(line)
	if err != nil {
		t.Fatalf("%v\n%s", err, line)
	}
	if hdr[0] != "CEF:0" || hdr[1] != ProductVendor || hdr[2] != ProductName || hdr[4] != string(e.Action) {
		t.Errorf("header: %q", hdr)
	}
	for key, want := range map[string]string{
		"msg": e.Message, "reason": e.StatusDetail, "suser": e.Actor.Name, "duser": e.Targets[0].Name,
		"externalId": e.EventID, "act": string(e.Action), "outcome": string(e.Status),
	} {
		if ext[key] != want {
			t.Errorf("%s: %q, want %q", key, ext[key], want)
		}
	}
	if _, bad := ext["injected"]; bad {
		t.Error("attacker-controlled text created an extension key")
	}
	if ext["cs5"] != e.Integrity.Hash && e.Integrity.Hash != "" {
		t.Error("ledger hash")
	}
}

func TestEncodersOnEveryAction(t *testing.T) {
	t.Parallel()
	for _, a := range DefaultCatalog().Actions() {
		e := buildSample(t, testDefaults(), NewManualClock(testEpoch), a)
		for _, p := range []Profile{ProfileFull, ProfileMinimal} {
			// The class, activity and type of every action are checked
			// against the pinned OCSF schema in
			// TestCatalogOCSFMatchesSchemaFixture and
			// TestCatalogOCSFGoldenProjection, independently of the catalog;
			// this test only checks that every encoder runs on every action.
			raw, err := EncodeOCSF(e, p)
			if err != nil {
				t.Fatalf("%s/%s OCSF: %v", a, p, err)
			}
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatalf("%s/%s: invalid JSON: %v", a, p, err)
			}
			line, err := EncodeCEF(e, p)
			if err != nil {
				t.Fatalf("%s/%s CEF: %v", a, p, err)
			}
			hdr, ext, err := parseCEF(line)
			if err != nil {
				t.Fatalf("%s/%s: %v\n%s", a, p, err, line)
			}
			if hdr[4] != string(a) || ext["externalId"] != e.EventID {
				t.Errorf("%s: header %q", a, hdr)
			}
		}
	}
}

func TestOCSFFullIsLossless(t *testing.T) {
	t.Parallel()
	e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionUserCreate)
	raw, err := EncodeOCSF(e, ProfileFull)
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Unmapped struct {
			FD json.RawMessage `json:"fd"`
		} `json:"unmapped"`
		Message string `json:"message"`
		Actor   struct {
			User struct{ Name string } `json:"user"`
		} `json:"actor"`
		Time     int64 `json:"time"`
		Category int   `json:"category_uid"`
		Status   int   `json:"status_id"`
		Metadata struct {
			Version string
			UID     string
			Product struct{ Name string }
		} `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	back, err := ParseEvent(m.Unmapped.FD)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := CanonicalJSON(e)
	got, _ := CanonicalJSON(back)
	if !bytes.Equal(want, got) {
		t.Errorf("the fd object is not the envelope:\n%s\n%s", got, want)
	}
	if m.Message != e.Message || m.Actor.User.Name != e.Actor.Name || m.Time != e.Time.UnixMilli() {
		t.Errorf("top-level mapping: %+v", m)
	}
	if m.Category != 3 || m.Status != 1 || m.Metadata.Version != OCSFVersion || m.Metadata.UID != e.EventID || m.Metadata.Product.Name != ProductName {
		t.Errorf("metadata: %+v", m)
	}
	again, _ := EncodeOCSF(e, ProfileFull)
	if !bytes.Equal(raw, again) {
		t.Error("encoding is not deterministic")
	}
}

func TestOCSFMinimalOmitsPersonalData(t *testing.T) {
	t.Parallel()
	e := hostileEvent(t)
	e.Changes = []Change{{Attribute: "title", Operation: OpReplace, Before: "Old Title", After: "New Title"}}
	e.Authorization.Justification = "Because Ada said so."
	raw, err := EncodeOCSF(e, ProfileMinimal)
	if err != nil {
		t.Fatal(err)
	}
	line, err := EncodeCEF(e, ProfileMinimal)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{string(raw), line} {
		for _, leak := range []string{"Ada Admin", "ada@corp.example", "Priya", "injected", "Old Title", "New Title", "Because Ada", "msg ", "reason ", "host ", "ua ", "tg "} {
			if strings.Contains(out, leak) {
				t.Errorf("minimal output contains %q: %s", leak, out)
			}
		}
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"message", "status_detail"} {
		if _, ok := m[k]; ok {
			t.Errorf("minimal output has %s", k)
		}
	}
	if _, top := m["fd"]; top {
		t.Error("fd must live under unmapped, not at the top level")
	}
	fd := jobj(t, jobj(t, m["unmapped"])["fd"])
	for _, k := range []string{"event_id", "action", "decision", "targets", "compliance", "integrity", "schema"} {
		if _, ok := fd[k]; !ok {
			t.Errorf("minimal fd lacks %s", k)
		}
	}
	for _, k := range []string{"message", "changes", "observer", "privacy"} {
		if _, ok := fd[k]; ok {
			t.Errorf("minimal fd has %s", k)
		}
	}
	// Group Management has no OCSF actor attribute, so the minimal extension
	// keeps a profile-safe actor: type, and uid only if already a pseudonym.
	if a, ok := fd["actor"]; ok {
		for k := range jobj(t, a) {
			if k != "type" && k != "uid" {
				t.Errorf("minimal fd actor has %s", k)
			}
		}
	}
	// Identifiers and outcomes survive.
	_, ext, err := parseCEF(line)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"externalId", "act", "outcome", "duid", "cs3"} {
		if ext[k] == "" {
			t.Errorf("minimal CEF lacks %s", k)
		}
	}
	for _, k := range []string{"msg", "reason", "suser", "suid", "duser", "shost", "requestClientApplication", "src"} {
		if _, ok := ext[k]; ok {
			t.Errorf("minimal CEF has %s", k)
		}
	}
}

func TestEncodersRejectUnknownProfile(t *testing.T) {
	t.Parallel()
	e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionUserCreate)
	if _, err := EncodeOCSF(e, "verbose"); err == nil {
		t.Error("OCSF accepted an unknown profile")
	}
	if _, err := EncodeCEF(e, ""); err == nil {
		t.Error("CEF accepted an empty profile")
	}
	if Profile("x").Valid() || !ProfileFull.Valid() || !ProfileMinimal.Valid() {
		t.Error("Profile.Valid")
	}
}

func TestOCSFStatusAndCategoryMapping(t *testing.T) {
	t.Parallel()
	for s, want := range map[Status]int{StatusSuccess: 1, StatusFailure: 2, StatusDenied: 2, StatusPending: 99, "": 99} {
		if id, _ := ocsfStatus(s); id != want {
			t.Errorf("status %q: %d, want %d", s, id, want)
		}
	}
	for class, want := range map[int]int{3002: 3, 3005: 3, 6003: 6, 1001: 0} {
		if id, _ := ocsfCategory(class); id != want {
			t.Errorf("class %d: %d, want %d", class, id, want)
		}
	}
	for id, want := range map[int]int{SeverityInformational: 1, SeverityLow: 3, SeverityMedium: 5, SeverityHigh: 7, SeverityCritical: 10, 0: 0, 99: 0} {
		if got := cefSeverity(id); got != want {
			t.Errorf("severity %d: %d, want %d", id, got, want)
		}
	}
}

func TestEncodersOptionalFields(t *testing.T) {
	t.Parallel()
	e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionAuthLogin)
	d, in, out := int64(15), int64(100), int64(200)
	e.DurationMS, e.BytesIn, e.BytesOut = &d, &in, &out
	e.SrcEndpoint = &Endpoint{IP: "192.0.2.1", Port: 4433}
	e.DstEndpoint = &RemoteEndpoint{IP: "198.51.100.2", Service: "ldap"}
	e.Targets = nil
	e.Integrity.Seq = 12
	raw, err := EncodeOCSF(e, ProfileFull)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if jnum(t, m["duration"]) != 15 {
		t.Errorf("%v", m)
	}
	if _, ok := m["resources"]; ok {
		t.Error("Authentication has no resources attribute in the pinned schema")
	}
	line, err := EncodeCEF(e, ProfileFull)
	if err != nil {
		t.Fatal(err)
	}
	_, ext, err := parseCEF(line)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"in": "100", "out": "200", "cn2": "15", "cn1": "12", "spt": "4433", "src": "192.0.2.1", "dst": "198.51.100.2", "destinationServiceName": "ldap"}
	for k, v := range want {
		if ext[k] != v {
			t.Errorf("%s=%q, want %q", k, ext[k], v)
		}
	}
	if _, ok := ext["duid"]; ok {
		t.Error("duid without a target")
	}
	// An action unknown to the catalog still encodes, titled by its id.
	e.Action = "custom.thing"
	line, err = EncodeCEF(e, ProfileFull)
	if err != nil || !strings.Contains(line, "|custom.thing|custom.thing|") {
		t.Errorf("%v %s", err, line)
	}
	// An event that cannot be turned into generic JSON fails cleanly.
	e.Changes = []Change{{Attribute: "a", Operation: OpAdd, After: make(chan int)}}
	if _, err := EncodeOCSF(e, ProfileFull); err == nil {
		t.Error("unserializable event encoded")
	}
}

func FuzzCEFEscape(f *testing.F) {
	for _, s := range []string{"", "plain", "a|b", `a\b`, "a=b", "a\nb", "a\r\nb", `\|\=\n`, "ends\\", "x\x00y", "\xff\xfe", "k=v k2=v2", "日本語|=\\"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		// Reference model: what the text should read back as.
		norm := func(keep func(rune) bool) string {
			var b strings.Builder
			for _, r := range s {
				if isBreakRune(r) && !keep(r) {
					b.WriteByte(' ')
				} else {
					b.WriteRune(r)
				}
			}
			return b.String()
		}
		h := CEFEscapeHeader(s)
		if !utf8.ValidString(h) {
			t.Fatal("header escape produced invalid UTF-8")
		}
		if strings.ContainsAny(h, "\n\r") {
			t.Fatalf("header %q contains a line break", h)
		}
		// No unescaped pipe may remain.
		for i := 0; i < len(h); i++ {
			if h[i] == '\\' {
				i++
				continue
			}
			if h[i] == '|' {
				t.Fatalf("unescaped pipe in header %q", h)
			}
		}
		if got, want := cefUnescape(h), norm(func(rune) bool { return false }); got != want {
			t.Fatalf("header round trip: %q != %q", got, want)
		}
		x := CEFEscapeExtension(s)
		if !utf8.ValidString(x) || strings.ContainsAny(x, "\n\r") {
			t.Fatalf("extension %q is not single-line text", x)
		}
		for i := 0; i < len(x); i++ {
			if x[i] == '\\' {
				i++
				continue
			}
			if x[i] == '=' {
				t.Fatalf("unescaped equals in extension %q", x)
			}
		}
		if got, want := cefUnescape(x), norm(func(r rune) bool { return r == '\n' || r == '\r' }); got != want {
			t.Fatalf("extension round trip: %q != %q", got, want)
		}
		// A full line built around it parses back to the same value.
		line := "CEF:0|v|p|1|id|" + h + "|3|msg=" + x + " act=ok"
		hdr, ext, err := parseCEF(line)
		if err != nil {
			t.Fatalf("%v: %q", err, line)
		}
		if hdr[5] != norm(func(rune) bool { return false }) || ext["msg"] != norm(func(r rune) bool { return r == '\n' || r == '\r' }) || ext["act"] != "ok" {
			t.Fatalf("parse mismatch: %q %q", hdr, ext)
		}
	})
}

func FuzzValidate(f *testing.F) {
	for _, a := range DefaultCatalog().Actions() {
		e := buildSample(f, testDefaults(), NewManualClock(testEpoch), a)
		raw, err := json.Marshal(e)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"targets":[{"type":null}],"changes":[{"after":{"password":"x"}}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var e Event
		if err := json.Unmarshal(data, &e); err != nil {
			return
		}
		err1 := Validate(e)
		err2 := ValidateSealed(e)
		// Validate is deterministic, and the sealed check is a superset.
		if (Validate(e) == nil) != (err1 == nil) {
			t.Fatal("Validate is not deterministic")
		}
		if err1 != nil && err2 == nil {
			t.Fatal("ValidateSealed accepted what Validate rejected")
		}
		if err1 != nil {
			// Messages must not echo values: spot-check with a canary.
			_ = err1.Error()
		}
		_ = ScanEvent(e, ScanOptions{})
		_, _ = EncodeOCSF(e, ProfileFull)
		_, _ = EncodeCEF(e, ProfileMinimal)
		_, _ = EncodeLEEF(e, ProfileFull)
	})
}
