// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"encoding/json"
	"fmt"
	"strings"
)

// minimalView returns the event as the minimal destination profile may
// show it (spec section 6): every value at a privacy.personal_data path is
// dropped unless it is already a pseudonym token. A caller that wants
// correlatable identifiers in a third-party analytics destination passes
// Pseudonymize(e) to the encoder; passing the full event drops the personal
// fields instead. Either way no personal plaintext leaves in the minimal
// profile.
func minimalView(e Event) (Event, error) {
	if len(e.Privacy.PersonalData) == 0 {
		return e, nil
	}
	g, err := toGeneric(e)
	if err != nil {
		return Event{}, err
	}
	for _, path := range e.Privacy.PersonalData {
		g, _ = dropPlaintextAt(g, strings.Split(path, "."))
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return Event{}, fmt.Errorf("%w: %w", ErrCanonical, err)
	}
	var out Event
	if err := json.Unmarshal(raw, &out); err != nil {
		return Event{}, fmt.Errorf("%w: %w", ErrCanonical, err)
	}
	return out, nil
}

// dropPlaintextAt walks node along segs and removes what it reaches unless it
// is a pseudonym token. The boolean says whether node itself is kept.
func dropPlaintextAt(node any, segs []string) (any, bool) {
	if len(segs) == 0 {
		s, ok := node.(string)
		return node, ok && IsPseudonymToken(s)
	}
	switch t := node.(type) {
	case map[string]any:
		if child, ok := t[segs[0]]; ok {
			if nc, keep := dropPlaintextAt(child, segs[1:]); keep {
				t[segs[0]] = nc
			} else {
				delete(t, segs[0])
			}
		}
	case []any:
		for i := range t {
			if segs[0] != "*" && itoa(i) != segs[0] {
				continue
			}
			if nc, keep := dropPlaintextAt(t[i], segs[1:]); keep {
				t[i] = nc
			} else {
				t[i] = ""
			}
		}
	}
	return node, true
}
