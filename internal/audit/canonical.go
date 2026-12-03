// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// maxJSONDepth bounds nesting so hostile input cannot exhaust the stack.
const maxJSONDepth = 64

// maxSafeInteger is 2^53, the largest magnitude at which every integer has an
// exact IEEE-754 double representation (RFC 7493 section 2.2).
const maxSafeInteger = 1 << 53

// Canonicalize rewrites one JSON text into canonical form, for hashing and
// signing. The rules follow RFC 8785 (JSON Canonicalization Scheme) as far as
// the standard library allows:
//
//   - Output is UTF-8 with no insignificant whitespace.
//   - Object members are sorted by the UTF-16 code units of their names
//     (not by UTF-8 bytes), as RFC 8785 section 3.2.3 requires.
//   - Strings escape only '"', '\\' and control characters below U+0020, using
//     the short forms \b \t \n \f \r and otherwise lower-case \u00xx. Nothing
//     else is escaped, including '/', '<', '>', '&', U+007F, U+2028 and U+2029.
//   - Numbers use the ECMAScript Number-to-String algorithm on the IEEE-754
//     double the literal denotes (RFC 8785 section 3.2.2.3): integers print
//     without exponent up to 1e21, -0 prints as 0, and 1.0, 1e2 and 100 all
//     canonicalize to their shortest form.
//
// Where this deliberately differs from, or is stricter than, RFC 8785:
//
//   - Numbers whose magnitude exceeds 2^53 are rejected, integer or not.
//     Integers beyond that would be silently rounded, so two different
//     identifiers could hash identically, and large floats would
//     canonicalize to integer-looking text that is itself rejected, which
//     would break canonicalization being a fixed point. Callers must send
//     such values as strings.
//   - Duplicate object member names are rejected. RFC 8785 inherits I-JSON's
//     ban on them; ambiguity here would let different readers see different
//     events behind one hash.
//   - Nesting deeper than 64 levels is rejected.
//   - Invalid UTF-8 in the input is replaced with U+FFFD by the decoder before
//     canonicalization, so the output is always valid UTF-8.
//
// Errors wrap ErrCanonical.
func Canonicalize(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := parseJSON(dec, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCanonical, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing data after JSON value", ErrCanonical)
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCanonical, err)
	}
	return buf.Bytes(), nil
}

// CanonicalJSON marshals v with encoding/json and canonicalizes the result.
func CanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCanonical, err)
	}
	return Canonicalize(raw)
}

// parseJSON reads one value into map[string]any, []any, string, json.Number,
// bool or nil, rejecting duplicate keys.
func parseJSON(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, errors.New("nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	d, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	var v any
	if d == '{' {
		v, err = parseObject(dec, depth)
	} else {
		v, err = parseArray(dec, depth)
	}
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != nil { // the closing delimiter
		return nil, err
	}
	return v, nil
}

// parseObject reads members up to, not including, the closing brace.
func parseObject(dec *json.Decoder, depth int) (map[string]any, error) {
	m := map[string]any{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := kt.(string) // the decoder guarantees a string key here
		if _, dup := m[key]; dup {
			return nil, errors.New("duplicate object member name")
		}
		val, err := parseJSON(dec, depth+1)
		if err != nil {
			return nil, err
		}
		m[key] = val
	}
	return m, nil
}

// parseArray reads elements up to, not including, the closing bracket.
func parseArray(dec *json.Decoder, depth int) ([]any, error) {
	arr := []any{}
	for dec.More() {
		val, err := parseJSON(dec, depth+1)
		if err != nil {
			return nil, err
		}
		arr = append(arr, val)
	}
	return arr, nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		buf.WriteString(strconv.FormatBool(t))
	case string:
		writeCanonicalString(buf, t)
	case json.Number:
		s, err := formatJSONNumber(t)
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case []any:
		return writeCanonicalArray(buf, t)
	case map[string]any:
		return writeCanonicalObject(buf, t)
	default:
		return fmt.Errorf("unsupported type %T", v)
	}
	return nil
}

func writeCanonicalArray(buf *bytes.Buffer, arr []any) error {
	buf.WriteByte('[')
	for i, el := range arr {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := writeCanonical(buf, el); err != nil {
			return err
		}
	}
	buf.WriteByte(']')
	return nil
}

func writeCanonicalObject(buf *bytes.Buffer, m map[string]any) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sortKeysUTF16(keys)
	buf.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		writeCanonicalString(buf, k)
		buf.WriteByte(':')
		if err := writeCanonical(buf, m[k]); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

// sortKeysUTF16 orders keys by UTF-16 code units, per RFC 8785 section 3.2.3.
func sortKeysUTF16(keys []string) {
	units := make(map[string][]uint16, len(keys))
	for _, k := range keys {
		units[k] = utf16.Encode([]rune(k))
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := units[keys[i]], units[keys[j]]
		for n := 0; n < len(a) && n < len(b); n++ {
			if a[n] != b[n] {
				return a[n] < b[n]
			}
		}
		return len(a) < len(b)
	})
}

const hexDigits = "0123456789abcdef"

func writeCanonicalString(buf *bytes.Buffer, s string) {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	buf.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			buf.WriteString(`\"`)
		case r == '\\':
			buf.WriteString(`\\`)
		case r == '\b':
			buf.WriteString(`\b`)
		case r == '\t':
			buf.WriteString(`\t`)
		case r == '\n':
			buf.WriteString(`\n`)
		case r == '\f':
			buf.WriteString(`\f`)
		case r == '\r':
			buf.WriteString(`\r`)
		case r < 0x20:
			buf.WriteString(`\u00`)
			buf.WriteByte(hexDigits[r>>4])
			buf.WriteByte(hexDigits[r&0x0f])
		default:
			buf.WriteRune(r)
		}
	}
	buf.WriteByte('"')
}

// formatJSONNumber implements RFC 8785 section 3.2.2.3 on a JSON number literal.
func formatJSONNumber(n json.Number) (string, error) {
	lit := string(n)
	f, err := strconv.ParseFloat(lit, 64)
	if err != nil {
		return "", fmt.Errorf("number out of range: %w", err)
	}
	if math.IsInf(f, 0) || math.IsNaN(f) {
		return "", errors.New("number is not finite")
	}
	if !strings.ContainsAny(lit, ".eE") {
		// Judge integer literals by their digits, not by the rounded double:
		// 9007199254740993 rounds to 2^53 and would otherwise slip through.
		u, perr := strconv.ParseUint(strings.TrimPrefix(lit, "-"), 10, 64)
		if perr != nil || u > maxSafeInteger {
			return "", errors.New("integer exceeds 2^53; send it as a string")
		}
	}
	if math.Abs(f) > maxSafeInteger {
		// Also keeps the output a fixed point: a float above 2^53 would
		// canonicalize to an integer-looking literal that is itself rejected.
		return "", errors.New("number magnitude exceeds 2^53; send it as a string")
	}
	return formatES6Number(f), nil
}

// formatES6Number is ECMAScript Number::toString(10) for a finite double.
func formatES6Number(f float64) string {
	if f == 0 {
		return "0" // also folds -0
	}
	neg := f < 0
	if neg {
		f = -f
	}
	// 'e' with precision -1 yields the shortest digits that round-trip.
	sci := strconv.FormatFloat(f, 'e', -1, 64) // d.ddddde±XX
	mant, expStr, _ := strings.Cut(sci, "e")
	digits := strings.Replace(mant, ".", "", 1)
	exp10, _ := strconv.Atoi(expStr) // always parses: produced by FormatFloat
	k := len(digits)
	n := exp10 + 1 // decimal point position relative to digits
	var out string
	switch {
	case k <= n && n <= 21:
		out = digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		out = digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		out = "0." + strings.Repeat("0", -n) + digits
	default:
		e := n - 1
		sign := "+"
		if e < 0 {
			sign = "-"
			e = -e
		}
		if k == 1 {
			out = digits + "e" + sign + strconv.Itoa(e)
		} else {
			out = digits[:1] + "." + digits[1:] + "e" + sign + strconv.Itoa(e)
		}
	}
	if neg {
		return "-" + out
	}
	return out
}
