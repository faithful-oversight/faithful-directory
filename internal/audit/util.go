// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

func itoa(i int) string { return strconv.Itoa(i) }

// toGeneric converts v to the generic JSON tree (map[string]any, []any,
// string, json.Number, bool, nil) via its JSON encoding.
func toGeneric(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCanonical, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	g, err := parseJSON(dec, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCanonical, err)
	}
	return g, nil
}

// CanonicalID returns the form of an identifier used to compare people:
// surrounding space removed, a GUID's braces and "urn:uuid:" prefix removed,
// and letters case-folded (the smallest member of each letter's fold class, so
// "S" and "ſ" agree). User IDs, GUIDs, SIDs and user principal names do not
// distinguish case, so this is the comparison approval rules use.
func CanonicalID(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.ToLower(s), "urn:uuid:")
	if len(s) > 2 && s[0] == '{' && s[len(s)-1] == '}' {
		s = s[1 : len(s)-1]
	}
	return strings.Map(func(r rune) rune {
		low := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < low {
				low = f
			}
		}
		return low
	}, s)
}
