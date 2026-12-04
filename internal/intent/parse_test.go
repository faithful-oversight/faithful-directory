// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package intent

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/faithful-oversight/faithful-directory/internal/flight"
)

const minimalJSON = `{"id":"INT-001","version":1,"sentence":"s","owner":"o","effects":[],"rules":[{"actions":["a"]}],"created_at":"2026-01-01T00:00:00Z"}`

func TestParseAcceptsSamples(t *testing.T) {
	t.Parallel()
	for _, n := range []string{"INT-014", "INT-021", "INT-002", "INT-008", "INT-011"} {
		in := load(t, n)
		if in.Status != StatusDraft || in.ID != n {
			t.Fatalf("%s: %+v", n, in)
		}
	}
	if _, err := Parse(strings.NewReader(minimalJSON)); err != nil {
		t.Fatal(err)
	}
}

func TestParseRejects(t *testing.T) {
	t.Parallel()
	rules := func(r string) string {
		return `{"id":"INT-001","version":1,"sentence":"s","owner":"o","rules":[` + r + `],"created_at":"2026-01-01T00:00:00Z"}`
	}
	cond := func(c string) string { return rules(`{"actions":["a"],"conditions":[` + c + `]}`) }
	long := strings.Repeat("x", 2000)
	many := func(n int, item string) string { return strings.TrimSuffix(strings.Repeat(item+",", n), ",") }
	cases := map[string]string{
		"empty":                 ``,
		"not json":              `nope`,
		"array":                 `[]`,
		"null":                  `null`,
		"trailing object":       minimalJSON + `{}`,
		"trailing garbage":      minimalJSON + ` x`,
		"unknown field":         strings.Replace(minimalJSON, `"owner"`, `"extra":1,"owner"`, 1),
		"status smuggled":       strings.Replace(minimalJSON, `"owner"`, `"status":"active","owner"`, 1),
		"approved_by smuggled":  strings.Replace(minimalJSON, `"owner"`, `"approved_by":"me","owner"`, 1),
		"unknown rule field":    rules(`{"actions":["a"],"allow_all":true}`),
		"unknown cond field":    cond(`{"attribute":"context.a","sql":"x"}`),
		"wrong type":            strings.Replace(minimalJSON, `"version":1`, `"version":"1"`, 1),
		"bad id":                strings.Replace(minimalJSON, "INT-001", "INT-1", 1),
		"lowercase id":          strings.Replace(minimalJSON, "INT-001", "int-001", 1),
		"id with newline":       strings.Replace(minimalJSON, "INT-001", `INT-001\n`, 1),
		"id too many digits":    strings.Replace(minimalJSON, "INT-001", "INT-1234567", 1),
		"version zero":          strings.Replace(minimalJSON, `"version":1`, `"version":0`, 1),
		"version negative":      strings.Replace(minimalJSON, `"version":1`, `"version":-3`, 1),
		"empty sentence":        strings.Replace(minimalJSON, `"sentence":"s"`, `"sentence":" "`, 1),
		"long sentence":         strings.Replace(minimalJSON, `"sentence":"s"`, `"sentence":"`+strings.Repeat("x", 1001)+`"`, 1),
		"control in sentence":   strings.Replace(minimalJSON, `"sentence":"s"`, `"sentence":"a\u0007b"`, 1),
		"newline in sentence":   strings.Replace(minimalJSON, `"sentence":"s"`, `"sentence":"a\nb"`, 1),
		"bidi in sentence":      strings.Replace(minimalJSON, `"sentence":"s"`, `"sentence":"a\u202eb"`, 1),
		"zero width in owner":   strings.Replace(minimalJSON, `"owner":"o"`, `"owner":"a\u200bb"`, 1),
		"line separator":        strings.Replace(minimalJSON, `"owner":"o"`, `"owner":"a\u2028b"`, 1),
		"no owner":              strings.Replace(minimalJSON, `"owner":"o"`, `"owner":""`, 1),
		"no created_at":         strings.Replace(minimalJSON, `,"created_at":"2026-01-01T00:00:00Z"`, ``, 1),
		"bad created_at":        strings.Replace(minimalJSON, `2026-01-01T00:00:00Z`, `yesterday`, 1),
		"no rules":              strings.Replace(minimalJSON, `[{"actions":["a"]}]`, `[]`, 1),
		"too many rules":        rules(many(33, `{"actions":["a"]}`)),
		"too many effects":      strings.Replace(minimalJSON, `"effects":[]`, `"effects":[`+many(33, `"e"`)+`]`, 1),
		"empty effect":          strings.Replace(minimalJSON, `"effects":[]`, `"effects":[""]`, 1),
		"long effect":           strings.Replace(minimalJSON, `"effects":[]`, `"effects":["`+strings.Repeat("e", 501)+`"]`, 1),
		"no actions":            rules(`{"actions":[]}`),
		"dup actions":           rules(`{"actions":["a","a"]}`),
		"too many actions":      rules(`{"actions":[` + manyActions(33) + `]}`),
		"empty action":          rules(`{"actions":[""]}`),
		"long action":           rules(`{"actions":["` + long + `"]}`),
		"bad effect":            rules(`{"effect":"allow","actions":["a"]}`),
		"bad principal type":    rules(`{"principal_type":"Us er","actions":["a"]}`),
		"reserved type":         rules(`{"principal_type":"if","actions":["a"]}`),
		"reserved namespace":    rules(`{"resource_type":"in::Host","actions":["a"]}`),
		"type injection":        rules(`{"resource_type":"T) when {true","actions":["a"]}`),
		"resource id no type":   rules(`{"resource_id":"x","actions":["a"]}`),
		"control in role":       rules(`{"principal_role":"a\nb","actions":["a"]}`),
		"attr not rooted":       cond(`{"attribute":"tier"}`),
		"attr bad root":         cond(`{"attribute":"user.tier"}`),
		"attr injection":        cond(`{"attribute":"resource.tier || true"}`),
		"attr reserved":         cond(`{"attribute":"resource.in"}`),
		"attr too long":         cond(`{"attribute":"resource.` + strings.Repeat("a", 200) + `"}`),
		"ref bad":               cond(`{"attribute":"resource.a","op":"==","ref":"x y"}`),
		"ref reserved":          cond(`{"attribute":"resource.a","op":"==","ref":"principal.is"}`),
		"op unknown":            cond(`{"attribute":"resource.a","op":"=~","value":1}`),
		"op eq no operand":      cond(`{"attribute":"resource.a","op":"=="}`),
		"op eq both operands":   cond(`{"attribute":"resource.a","op":"==","value":1,"ref":"principal.a"}`),
		"bare with value":       cond(`{"attribute":"resource.a","value":1}`),
		"bare with ref":         cond(`{"attribute":"resource.a","ref":"principal.a"}`),
		"lt with ref":           cond(`{"attribute":"resource.a","op":"<","ref":"principal.a"}`),
		"lt with string":        cond(`{"attribute":"resource.a","op":"<","value":"x"}`),
		"lt without value":      cond(`{"attribute":"resource.a","op":"<"}`),
		"float value":           cond(`{"attribute":"resource.a","op":"==","value":1.5}`),
		"exponent value":        cond(`{"attribute":"resource.a","op":"==","value":1e3}`),
		"huge value":            cond(`{"attribute":"resource.a","op":"==","value":99999999999999999999}`),
		"array value":           cond(`{"attribute":"resource.a","op":"==","value":[1]}`),
		"object value":          cond(`{"attribute":"resource.a","op":"==","value":{}}`),
		"control in string val": cond(`{"attribute":"resource.a","op":"==","value":"a\u0000"}`),
		"long string val":       cond(`{"attribute":"resource.a","op":"==","value":"` + strings.Repeat("v", 257) + `"}`),
		"too many conditions":   cond(many(17, `{"attribute":"context.a"}`)),
		"too many unless":       rules(`{"actions":["a"],"unless":[` + many(17, `{"attribute":"context.a"}`) + `]}`),
		"approvals zero":        rules(`{"actions":["a"],"approvals":{"count":0}}`),
		"approvals huge":        rules(`{"actions":["a"],"approvals":{"count":11}}`),
		"approval roles dup":    rules(`{"actions":["a"],"approvals":{"count":1,"roles":["x","x"]}}`),
		"duration garbage":      rules(`{"actions":["a"],"max_duration":"four hours"}`),
		"duration order":        rules(`{"actions":["a"],"max_duration":"30m4h"}`),
		"duration injection":    rules(`{"actions":["a"],"max_duration":"4h\") || true //"}`),
		"forbid approvals":      rules(`{"effect":"forbid","actions":["a"],"approvals":{"count":1}}`),
		"forbid duration":       rules(`{"effect":"forbid","actions":["a"],"max_duration":"1h"}`),
		"forbid ticket":         rules(`{"effect":"forbid","actions":["a"],"require_ticket":true}`),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseBytes([]byte(in))
			if err == nil {
				t.Fatalf("accepted: %+v", got)
			}
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("untyped error: %v", err)
			}
			var ve *ValidationError
			if !errors.As(err, &ve) || ve.Field == "" || !strings.Contains(err.Error(), ve.Field) {
				t.Fatalf("no field in error: %v", err)
			}
		})
	}
}

func TestParseSizeLimit(t *testing.T) {
	t.Parallel()
	pad := strings.Repeat(" ", MaxInputBytes)
	if _, err := ParseBytes([]byte(minimalJSON + pad)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v", err)
	}
	if _, err := Parse(strings.NewReader(minimalJSON + pad)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("reader: %v", err)
	}
	// Exactly at the limit is accepted.
	pad = strings.Repeat(" ", MaxInputBytes-len(minimalJSON))
	if _, err := ParseBytes([]byte(minimalJSON + pad)); err != nil {
		t.Fatalf("at limit: %v", err)
	}
	// An endless reader is cut off rather than buffered.
	if _, err := Parse(io.LimitReader(zeros{}, 1<<30)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("endless: %v", err)
	}
	if _, err := Parse(iotest.ErrReader(errors.New("disk"))); err == nil || !strings.Contains(err.Error(), "disk") {
		t.Fatalf("read error: %v", err)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

func TestParseStatusIsAlwaysDraft(t *testing.T) {
	t.Parallel()
	in, err := ParseBytes([]byte(minimalJSON))
	if err != nil {
		t.Fatal(err)
	}
	if in.Status != StatusDraft || in.Author != "" || in.ApprovedBy != "" || !in.ApprovedAt.IsZero() {
		t.Fatalf("%+v", in)
	}
}

func TestMarshalRoundTrip(t *testing.T) {
	t.Parallel()
	for _, n := range []string{"INT-014", "INT-021", "INT-002", "INT-008", "INT-011"} {
		in := load(t, n)
		out, err := in.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParseBytes(out)
		if err != nil {
			t.Fatalf("%s: %v\n%s", n, err, out)
		}
		a, _ := Compile(in)
		b, _ := Compile(back)
		if a != b {
			t.Fatalf("%s: round trip changed the compiled policy", n)
		}
		if bytes.Contains(out, []byte("status")) || bytes.Contains(out, []byte("approved")) {
			t.Fatal("lifecycle fields leaked into JSON")
		}
	}
}

func TestValueJSON(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ in, want string }{
		{`"x"`, `"x"`}, {`7`, `7`}, {`-7`, `-7`}, {`true`, `true`}, {`false`, `false`}, {` 5 `, `5`},
	} {
		var v Value
		if err := json.Unmarshal([]byte(c.in), &v); err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		out, err := json.Marshal(v)
		if err != nil || string(out) != c.want {
			t.Fatalf("%s: %s %v", c.in, out, err)
		}
	}
	if _, err := json.Marshal(Value{}); err == nil {
		t.Fatal("empty value marshaled")
	}
	var v Value
	for _, bad := range []string{`null`, `1.5`, `[]`, `{}`, `"unterminated`, ``} {
		if err := v.UnmarshalJSON([]byte(bad)); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if n, ok := LongValue(3).IsLong(); !ok || n != 3 {
		t.Fatal("IsLong")
	}
	if _, ok := StringValue("3").IsLong(); ok {
		t.Fatal("IsLong on string")
	}
	if BoolValue(true).cedar() != "true" || LongValue(-2).cedar() != "-2" {
		t.Fatal("cedar literals")
	}
}

func TestValidIntentID(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		id   string
		want bool
	}{
		{"INT-014", true}, {"INT-0001", true}, {"INT-1", false}, {"INT-14", false},
		{"INT-014\n", false}, {"XINT-014", false}, {" INT-014", false}, {"INT-ABC", false},
	} {
		if ValidIntentID(c.id) != c.want {
			t.Fatalf("%q", c.id)
		}
	}
}

func FuzzParseIntent(f *testing.F) {
	for _, n := range []string{"INT-014", "INT-021", "INT-002", "INT-008", "INT-011"} {
		data, err := readTestdata(n)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte(minimalJSON))
	f.Add([]byte(`{"id":"INT-001","version":1,"sentence":"s\"","owner":"o","rules":[{"actions":["a\"]; permit (principal, action, resource); //"],"principal_role":"\\"}],"created_at":"2026-01-01T00:00:00Z"}`))
	f.Add([]byte(`{`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, data []byte) {
		in, err := ParseBytes(data)
		if err != nil {
			if in != nil {
				t.Fatal("result returned with error")
			}
			if !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrTooLarge) {
				t.Fatalf("untyped error: %v", err)
			}
			return
		}
		if in.Status != StatusDraft || in.Validate() != nil {
			t.Fatal("parsed intent is not a valid draft")
		}
		out, err := Compile(in)
		if err != nil {
			t.Fatalf("a parsed intent must compile: %v", err)
		}
		again, _ := Compile(in)
		if out != again {
			t.Fatal("non-deterministic compile")
		}
		if err := checkCedarShape(out); err != nil {
			t.Fatalf("compiled text is malformed: %v\n%s", err, out)
		}
		if n := strings.Count(out, "\n@intent("); n != len(in.Rules) {
			t.Fatalf("%d policies for %d rules; text escaped its context:\n%s", n, len(in.Rules), out)
		}
		for l := range strings.SplitSeq(out, "\n") {
			if strings.HasPrefix(l, "//") && strings.ContainsAny(l, "\r\u2028\u2029") {
				t.Fatal("comment contains a line break")
			}
		}
		// Round trip through JSON must preserve the compiled policy.
		enc, err := in.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParseBytes(enc)
		if err != nil {
			t.Fatalf("round trip: %v", err)
		}
		if b, _ := Compile(back); b != out {
			t.Fatal("round trip changed the policy")
		}
	})
}

func readTestdata(name string) ([]byte, error) {
	return os.ReadFile("testdata/" + name + ".json")
}

func manyActions(n int) string {
	out := make([]string, 0, n)
	for i := range n {
		out = append(out, `"a`+strings.Repeat("b", i)+`"`)
	}
	return strings.Join(out, ",")
}

// The flight package duplicates the intent ID rule (it cannot import this
// package); this test keeps the two in step.
func TestIntentIDRuleMatchesFlight(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"INT-014", "INT-1", "INT-12", "INT-123456", "INT-1234567", "int-014", "INT-01a", "INT-014\n", "", " INT-014", "INT-０１４"} {
		if ValidIntentID(id) != flight.ValidIntentID(id) {
			t.Errorf("rules diverge on %q", id)
		}
	}
}
