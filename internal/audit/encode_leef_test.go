// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// leefUnescapeHeader reverses LEEFEscapeHeader.
func leefUnescapeHeader(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// parseLEEF is an independent reader of LEEF 2.0: six unescaped pipes end the
// header (the sixth field declares the delimiter), then attributes are
// separated by that delimiter and split at the first equals sign.
// leefDelimiterOf reads the header's delimiter field: empty means tab, "x" or
// "0x" plus 1 to 4 hex digits names a character, and anything else must be a
// single character.
func leefDelimiterOf(field string) (string, error) {
	if field == "" {
		return "\t", nil
	}
	if hex, ok := strings.CutPrefix(field, "0x"); ok || strings.HasPrefix(field, "x") {
		if !ok {
			hex = field[1:]
		}
		if n, err := strconv.ParseUint(hex, 16, 16); err == nil && len(hex) <= 4 {
			return string(rune(uint16(n))), nil
		}
	}
	if utf8.RuneCountInString(field) == 1 {
		return field, nil
	}
	return "", errors.New("bad delimiter field " + field)
}

func parseLEEF(line string) (header []string, attrs map[string]string, err error) {
	if !strings.HasPrefix(line, "LEEF:2.0|") {
		return nil, nil, errors.New("no LEEF 2.0 prefix")
	}
	var cur strings.Builder
	i := 0
	for ; i < len(line) && len(header) < 6; i++ {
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
	if len(header) != 6 {
		return nil, nil, errors.New("fewer than six header fields")
	}
	delim, err := leefDelimiterOf(header[5])
	if err != nil {
		return nil, nil, err
	}
	attrs = map[string]string{}
	if i >= len(line) {
		return header, attrs, nil
	}
	for kv := range strings.SplitSeq(line[i:], delim) {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, nil, errors.New("attribute without a key: " + kv)
		}
		if _, dup := attrs[k]; dup {
			return nil, nil, errors.New("duplicate key " + k)
		}
		attrs[k] = v
	}
	for j := range header {
		header[j] = leefUnescapeHeader(header[j])
	}
	return header, attrs, nil
}

func TestLEEFEscaping(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ in, header, value string }{
		{"plain", "plain", "plain"},
		{"a|b", `a\|b`, "a|b"},
		{`a\b`, `a\\b`, `a\b`},
		{"a=b", "a=b", "a=b"},
		{"a\tb", "a b", "a b"},
		{"a\nb\r\nc", "a b  c", "a b  c"},
		{"a\x00b\x7fc", "a b c", "a b c"},
		{"a\u0085b c d", "a b c d", "a b c d"},
		{"\xff", "�", "�"},
		{"日本語", "日本語", "日本語"},
		{`ends\`, `ends\\`, `ends\`},
	} {
		if got := LEEFEscapeHeader(c.in); got != c.header {
			t.Errorf("header %q: %q, want %q", c.in, got, c.header)
		}
		if got := LEEFSanitizeValue(c.in, LEEFDelimiter); got != c.value {
			t.Errorf("value %q: %q, want %q", c.in, got, c.value)
		}
	}
	if got := LEEFSanitizeValue("a^b\tc", '^'); got != "a b\x20c" {
		t.Errorf("custom delimiter: %q", got)
	}
	if got := LEEFSanitizeValue("a¦b", '¦'); got != "a b" {
		t.Errorf("multibyte delimiter: %q", got)
	}
}

func TestLEEFDelimiterField(t *testing.T) {
	t.Parallel()
	for field, want := range map[string]string{"": "\t", "x09": "\t", "0x5e": "^", "x5E": "^", "^": "^", "x7c": "|"} {
		if got, err := leefDelimiterOf(field); err != nil || got != want {
			t.Errorf("%q: %q, %v", field, got, err)
		}
	}
	for _, bad := range []string{"xyz", "x12345", "ab", "0x"} {
		if _, err := leefDelimiterOf(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// A parser that honors a declared caret delimiter splits a caret line.
	hdr, attrs, err := parseLEEF("LEEF:2.0|v|p|1|id|^|a=1^b=2")
	if err != nil || hdr[4] != "id" || attrs["a"] != "1" || attrs["b"] != "2" {
		t.Errorf("%v %q %v", err, hdr, attrs)
	}
	for _, line := range []string{"nope", "LEEF:2.0|a|b", "LEEF:2.0|v|p|1|id|x09|novalue", "LEEF:2.0|v|p|1|id|x09|a=1\ta=2", "LEEF:2.0|v|p|1|id|zz9|a=1"} {
		if _, _, err := parseLEEF(line); err == nil {
			t.Errorf("parsed %q", line)
		}
	}
	if _, attrs, err := parseLEEF("LEEF:2.0|v|p|1|id|x09|"); err != nil || len(attrs) != 0 {
		t.Errorf("empty attributes: %v %v", err, attrs)
	}
}

func TestLEEFHeaderAndMapping(t *testing.T) {
	t.Parallel()
	e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionGroupMemberAdd)
	e.Integrity.Seq = 12
	e.Integrity.Hash = "abc123"
	d := int64(15)
	e.DurationMS = &d
	in, out := int64(100), int64(200)
	e.BytesIn, e.BytesOut = &in, &out
	e.DstEndpoint = &RemoteEndpoint{IP: "198.51.100.2", Hostname: "dc1.corp.example", Service: "ldap"}
	line, err := EncodeLEEF(e, ProfileFull)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(line, "LEEF:2.0|"+ProductVendor+"|"+ProductName+"|") || !strings.Contains(line, "|"+string(e.Action)+"|x09|") {
		t.Errorf("header: %.120s", line)
	}
	if strings.ContainsAny(line, "\n\r") {
		t.Fatal("LEEF line spans lines")
	}
	hdr, attrs, err := parseLEEF(line)
	if err != nil {
		t.Fatalf("%v\n%s", err, line)
	}
	if hdr[3] != e.Observer.Version || hdr[4] != string(e.Action) || hdr[5] != "x09" {
		t.Errorf("header %q", hdr)
	}
	spec := mustSpec(t, e.Action)
	want := map[string]string{
		"devTime": strconv.FormatInt(e.Time.UnixMilli(), 10), "eventUid": e.EventID, "action": string(e.Action),
		"outcome": string(e.Status), "sev": strconv.Itoa(cefSeverity(e.SeverityID)), "cat": spec.Group,
		"usrName": e.Actor.Name, "actorUid": e.Actor.UID, "targetName": e.Targets[0].Name, "targetUid": e.Targets[0].UID,
		"targetTypes": string(e.Targets[0].Type), "src": e.SrcEndpoint.IP, "srcPort": strconv.Itoa(e.SrcEndpoint.Port),
		"srcHost": e.SrcEndpoint.Hostname, "userAgent": e.SrcEndpoint.UserAgent,
		"dst": "198.51.100.2", "dstHost": "dc1.corp.example", "dstService": "ldap",
		"bytesIn": "100", "bytesOut": "200", "durationMs": "15", "ledgerSeq": "12", "ledgerHash": "abc123",
		"decision": string(e.Authorization.Decision), "compliance": strings.Join(e.Compliance, ","), "msg": e.Message,
	}
	for k, v := range want {
		if attrs[k] != v {
			t.Errorf("%s=%q, want %q", k, attrs[k], v)
		}
	}
	// An unknown action still encodes, without a category.
	e.Action = "custom.thing"
	line, err = EncodeLEEF(e, ProfileFull)
	if err != nil || !strings.Contains(line, "|custom.thing|x09|") || strings.Contains(line, "cat=") {
		t.Errorf("%v %s", err, line)
	}
	// Without a target or sequence the matching attributes are absent.
	e.Targets, e.Integrity.Seq = nil, 0
	line, _ = EncodeLEEF(e, ProfileFull)
	for _, k := range []string{"targetUid=", "targetTypes=", "ledgerSeq="} {
		if strings.Contains(line, k) {
			t.Errorf("%s present: %s", k, line)
		}
	}
}

func TestLEEFHostileContent(t *testing.T) {
	t.Parallel()
	e := hostileEvent(t)
	e.Actor.Name = "act|or=\tinjected2=true x"
	line, err := EncodeLEEF(e, ProfileFull)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(line, "\n\r  \u0085") {
		t.Fatal("encoded LEEF contains a line break")
	}
	hdr, attrs, err := parseLEEF(line)
	if err != nil {
		t.Fatalf("%v\n%s", err, line)
	}
	if len(hdr) != 6 || hdr[4] != string(e.Action) {
		t.Errorf("header %q", hdr)
	}
	for _, k := range []string{"injected", "injected2", "fake"} {
		if _, bad := attrs[k]; bad {
			t.Errorf("attacker-controlled text created attribute %s", k)
		}
	}
	for key, raw := range map[string]string{
		"msg": e.Message, "reason": e.StatusDetail, "usrName": e.Actor.Name, "targetName": e.Targets[0].Name,
	} {
		if want := LEEFSanitizeValue(raw, LEEFDelimiter); attrs[key] != want {
			t.Errorf("%s: %q, want %q", key, attrs[key], want)
		}
	}
	// The attribute count equals the delimiter count plus one: no value split.
	if n := strings.Count(line[strings.Index(line, "|x09|")+5:], "\t") + 1; n != len(attrs) {
		t.Errorf("%d attributes counted, parsed %d", n, len(attrs))
	}
}

func TestLEEFMinimalOmitsPersonalData(t *testing.T) {
	t.Parallel()
	e := hostileEvent(t)
	line, err := EncodeLEEF(e, ProfileMinimal)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"Ada Admin", "ada@corp.example", "injected", "msg ", "reason ", "host ", "ua ", "tg "} {
		if strings.Contains(line, leak) {
			t.Errorf("minimal LEEF contains %q: %s", leak, line)
		}
	}
	_, attrs, err := parseLEEF(line)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"eventUid", "action", "outcome", "targetUid", "compliance", "sev", "devTime"} {
		if attrs[k] == "" {
			t.Errorf("minimal LEEF lacks %s", k)
		}
	}
	for _, k := range []string{"msg", "reason", "usrName", "actorUid", "targetName", "srcHost", "userAgent", "dstHost", "src"} {
		if _, ok := attrs[k]; ok {
			t.Errorf("minimal LEEF has %s", k)
		}
	}
}

func TestLEEFOnEveryAction(t *testing.T) {
	t.Parallel()
	for _, a := range DefaultCatalog().Actions() {
		e := buildSample(t, testDefaults(), NewManualClock(testEpoch), a)
		for _, p := range []Profile{ProfileFull, ProfileMinimal} {
			line, err := EncodeLEEF(e, p)
			if err != nil {
				t.Fatalf("%s/%s: %v", a, p, err)
			}
			hdr, attrs, err := parseLEEF(line)
			if err != nil {
				t.Fatalf("%s/%s: %v\n%s", a, p, err, line)
			}
			if hdr[4] != string(a) || attrs["eventUid"] != e.EventID || attrs["cat"] == "" {
				t.Errorf("%s: header %q attrs %v", a, hdr, attrs)
			}
			if len(hdr[4]) > 255 {
				t.Errorf("%s: event id longer than 255", a)
			}
		}
	}
}

func TestLEEFRejectsUnknownProfile(t *testing.T) {
	t.Parallel()
	e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionUserCreate)
	if _, err := EncodeLEEF(e, "verbose"); err == nil {
		t.Error("LEEF accepted an unknown profile")
	}
}

func FuzzLEEFEscape(f *testing.F) {
	for _, s := range []string{"", "plain", "a|b", `a\b`, "a=b", "a\nb", "a\r\nb", "a\tb", `\|\=\n`, "ends\\", "x\x00y", "\xff\xfe", "k=v\tk2=v2", "a b\u0085c", "日本語|=\\"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		var model strings.Builder // what s should read back as, header or value
		for _, r := range s {
			if isBreakRune(r) {
				model.WriteByte(' ')
			} else {
				model.WriteRune(r)
			}
		}
		h := LEEFEscapeHeader(s)
		if !utf8.ValidString(h) || strings.ContainsAny(h, "\n\r\t  \u0085") {
			t.Fatalf("header %q is not single-line text", h)
		}
		for i := 0; i < len(h); i++ {
			if h[i] == '\\' {
				i++
				continue
			}
			if h[i] == '|' {
				t.Fatalf("unescaped pipe in header %q", h)
			}
		}
		if got := leefUnescapeHeader(h); got != model.String() {
			t.Fatalf("header round trip: %q != %q", got, model.String())
		}
		for _, delim := range []rune{LEEFDelimiter, '^', '¦', '|'} {
			v := LEEFSanitizeValue(s, delim)
			if !utf8.ValidString(v) || strings.ContainsRune(v, delim) || strings.ContainsAny(v, "\n\r\t  \u0085") {
				t.Fatalf("value %q (delimiter %q) is not safe", v, delim)
			}
			if utf8.RuneCountInString(v) != utf8.RuneCountInString(model.String()) {
				t.Fatalf("value %q lost or gained characters against %q", v, s)
			}
		}
		// A whole line built around the text parses back with the same attributes.
		line := "LEEF:2.0|v|p|1|" + h + "|x09|msg=" + LEEFSanitizeValue(s, LEEFDelimiter) + "\tact=ok"
		hdr, attrs, err := parseLEEF(line)
		if err != nil {
			t.Fatalf("%v: %q", err, line)
		}
		if hdr[4] != model.String() || attrs["act"] != "ok" || len(attrs) != 2 {
			t.Fatalf("parse mismatch: %q %q", hdr, attrs)
		}
	})
}
