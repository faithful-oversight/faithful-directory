// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package intent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Parse reads and validates an intent from JSON. The input is untrusted: it is
// limited to MaxInputBytes (ErrTooLarge beyond that), unknown fields and
// trailing data are rejected, and the result must pass Validate. The returned
// intent is a Draft; lifecycle fields cannot be supplied.
func Parse(r io.Reader) (*Intent, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxInputBytes+1))
	if err != nil {
		return nil, fmt.Errorf("intent: reading input: %w", err)
	}
	return ParseBytes(data)
}

// ParseBytes is Parse for a byte slice.
func ParseBytes(data []byte) (*Intent, error) {
	if len(data) > MaxInputBytes {
		return nil, ErrTooLarge
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var in Intent
	if err := dec.Decode(&in); err != nil {
		return nil, invalid("json", "%v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, invalid("json", "unexpected data after the intent")
	}
	if err := in.Validate(); err != nil {
		return nil, err
	}
	in.Status = StatusDraft
	return &in, nil
}

// Marshal renders the intent's content as JSON (lifecycle fields excluded).
func (i *Intent) Marshal() ([]byte, error) {
	return json.MarshalIndent(i, "", "  ")
}
