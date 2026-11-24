// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// maxRecordBytes bounds one JSON Lines record so a corrupt or hostile file
// cannot exhaust memory.
const maxRecordBytes = 4 << 20

// marshalRecord is the one way this package serializes a record: compact JSON
// without HTML escaping (so "<" costs one byte, not six) and without a
// trailing newline. The ledger hashes what it parses back from this text, and
// FileStore writes exactly this text.
func marshalRecord(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// scanJSONL calls fn for every complete line. A final line without a newline
// is ErrTruncated: every record this package writes ends with one, so a
// missing newline means a write was cut short. Blank lines are ErrCorrupt.
func scanJSONL(r io.Reader, fn func(line int, raw []byte) error) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var buf []byte
	line := 1
	for {
		chunk, err := br.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > maxRecordBytes {
			return fmt.Errorf("%w: line %d is longer than %d bytes", ErrCorrupt, line, maxRecordBytes)
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if len(buf) > 0 {
				return fmt.Errorf("%w: line %d has no terminating newline", ErrTruncated, line)
			}
			return nil
		case err != nil:
			return err
		}
		rec := buf[:len(buf)-1]
		if len(bytes.TrimSpace(rec)) == 0 {
			return fmt.Errorf("%w: line %d is blank", ErrCorrupt, line)
		}
		if err := fn(line, rec); err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
		buf = buf[:0]
		line++
	}
}

// ScanEventsJSONL parses a JSON Lines stream of events strictly and calls fn
// for each one in order, so a large ledger need not be held in memory. It
// stops at the first error, from the stream, the parser or fn.
func ScanEventsJSONL(r io.Reader, fn func(Event) error) error {
	return scanJSONL(r, func(_ int, raw []byte) error {
		e, err := ParseEvent(raw)
		if err != nil {
			return err
		}
		return fn(e)
	})
}

// ReadEventsJSONL parses a JSON Lines stream of events strictly into memory.
func ReadEventsJSONL(r io.Reader) ([]Event, error) {
	var out []Event
	err := ScanEventsJSONL(r, func(e Event) error {
		out = append(out, e)
		return nil
	})
	return out, err
}

// ReadCheckpointsJSONL parses a JSON Lines stream of checkpoints strictly.
func ReadCheckpointsJSONL(r io.Reader) ([]Checkpoint, error) {
	var out []Checkpoint
	err := scanJSONL(r, func(_ int, raw []byte) error {
		c, err := ParseCheckpoint(raw)
		if err != nil {
			return err
		}
		out = append(out, c)
		return nil
	})
	return out, err
}
