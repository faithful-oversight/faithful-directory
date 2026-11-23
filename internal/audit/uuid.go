// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sync"
	"time"
)

var uuidv7Re = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// ValidUUIDv7 reports whether s is a lower-case canonical RFC 9562 UUIDv7.
func ValidUUIDv7(s string) bool { return uuidv7Re.MatchString(s) }

const maxUUIDv7Millis = 1<<48 - 1

// formatUUIDv7 lays out RFC 9562 section 5.7: 48-bit Unix milliseconds,
// version 7, 12 bits rand_a, variant 10, 62 bits rand_b.
func formatUUIDv7(ms int64, randA uint16, tail [8]byte) string {
	var b [16]byte
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(ms)) // #nosec G115 -- range checked by caller
	copy(b[0:6], ts[2:8])
	b[6] = 0x70 | byte(randA>>8)&0x0f
	b[7] = byte(randA & 0xff)
	copy(b[8:], tail[:])
	b[8] = 0x80 | b[8]&0x3f
	var h [32]byte
	hex.Encode(h[:], b[:])
	s := string(h[:])
	return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:32]
}

func uuidMillis(t time.Time) (int64, error) {
	ms := t.UnixMilli()
	if ms < 0 || ms > maxUUIDv7Millis {
		return 0, errors.New("audit: time outside UUIDv7 range")
	}
	return ms, nil
}

// NewUUIDv7 returns a UUIDv7 for time t using r for randomness (crypto/rand
// when r is nil). Identifiers from separate calls within one millisecond are
// not ordered; use a UUIDv7Generator when that matters.
func NewUUIDv7(t time.Time, r io.Reader) (string, error) {
	if r == nil {
		r = rand.Reader
	}
	ms, err := uuidMillis(t)
	if err != nil {
		return "", err
	}
	var rnd [10]byte
	if _, err := io.ReadFull(r, rnd[:]); err != nil {
		return "", fmt.Errorf("audit: reading entropy: %w", err)
	}
	var tail [8]byte
	copy(tail[:], rnd[2:])
	return formatUUIDv7(ms, binary.BigEndian.Uint16(rnd[0:2])&0x0fff, tail), nil
}

// UUIDv7Time extracts the embedded millisecond timestamp.
func UUIDv7Time(s string) (time.Time, error) {
	if !ValidUUIDv7(s) {
		return time.Time{}, errors.New("audit: not a UUIDv7")
	}
	raw, err := hex.DecodeString(s[0:8] + s[9:13])
	if err != nil {
		return time.Time{}, fmt.Errorf("audit: decoding UUIDv7: %w", err)
	}
	var ts [8]byte
	copy(ts[2:], raw)
	return time.UnixMilli(int64(binary.BigEndian.Uint64(ts[:]))).UTC(), nil // #nosec G115 -- 48-bit value
}

// UUIDv7Generator produces strictly increasing UUIDv7 values, using the
// 12-bit rand_a field as a counter within one millisecond (RFC 9562
// section 6.2, method 1). If the supplied time moves backwards the generator
// keeps using the last timestamp, so output order never regresses.
type UUIDv7Generator struct {
	mu      sync.Mutex
	rand    io.Reader
	lastMS  int64
	counter uint16
}

// NewUUIDv7Generator returns a generator reading entropy from r (crypto/rand when nil).
func NewUUIDv7Generator(r io.Reader) *UUIDv7Generator {
	if r == nil {
		r = rand.Reader
	}
	return &UUIDv7Generator{rand: r, lastMS: -1}
}

// Next returns the next identifier for time t.
func (g *UUIDv7Generator) Next(t time.Time) (string, error) {
	ms, err := uuidMillis(t)
	if err != nil {
		return "", err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var rnd [10]byte
	if _, err := io.ReadFull(g.rand, rnd[:]); err != nil {
		return "", fmt.Errorf("audit: reading entropy: %w", err)
	}
	switch {
	case ms > g.lastMS:
		g.lastMS = ms
		// Start below 0x800 so a long run inside one millisecond cannot overflow.
		g.counter = binary.BigEndian.Uint16(rnd[0:2]) & 0x07ff
	default:
		g.counter++
		if g.counter > 0x0fff {
			if g.lastMS >= maxUUIDv7Millis {
				return "", errors.New("audit: UUIDv7 counter exhausted")
			}
			g.lastMS++
			g.counter = binary.BigEndian.Uint16(rnd[0:2]) & 0x07ff
		}
	}
	var tail [8]byte
	copy(tail[:], rnd[2:])
	return formatUUIDv7(g.lastMS, g.counter, tail), nil
}

var defaultUUIDGen = NewUUIDv7Generator(nil)
