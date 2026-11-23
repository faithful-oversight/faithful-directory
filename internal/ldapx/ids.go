// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package ldapx

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const maxSIDLength = 256

// maxSubAuthorities is the maximum number of sub-authorities in a SID.
const maxSubAuthorities = 15

// FormatObjectGUID renders the raw 16 bytes of an objectGUID attribute (the
// value as transmitted by AD) in the canonical 8-4-4-4-12 string form.
//
// AD stores a GUID as the Windows GUID structure in little-endian: the first
// three fields (4, 2 and 2 bytes) are byte-reversed relative to the string
// form and the last 8 bytes are in string order. Example: the bytes
// 33 22 11 00 55 44 77 66 88 99 aa bb cc dd ee ff render as
// 00112233-4455-6677-8899-aabbccddeeff.
func FormatObjectGUID(g [16]byte) string {
	var b [36]byte
	order := [16]int{3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15}
	pos := 0
	for i, src := range order {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			b[pos] = '-'
			pos++
		}
		b[pos] = hexLower[g[src]>>4]
		b[pos+1] = hexLower[g[src]&0x0f]
		pos += 2
	}
	return string(b[:])
}

// ParseObjectGUID parses the 8-4-4-4-12 form (hex digits of either case,
// optionally enclosed in braces) into the raw mixed-endian bytes used by AD.
func ParseObjectGUID(s string) ([16]byte, error) {
	var g [16]byte
	bad := fmt.Errorf("%w: %q", ErrInvalidGUID, clip(s))
	if len(s) == 38 && s[0] == '{' && s[37] == '}' {
		s = s[1:37]
	}
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return g, bad
	}
	raw, err := hex.DecodeString(s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:])
	if err != nil {
		return g, bad
	}
	order := [16]int{3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15}
	for i, dst := range order {
		g[dst] = raw[i]
	}
	return g, nil
}

// ObjectGUIDFromBytes converts a raw attribute value to a [16]byte.
func ObjectGUIDFromBytes(b []byte) ([16]byte, error) {
	var g [16]byte
	if len(b) != len(g) {
		return g, fmt.Errorf("%w: length %d, want 16", ErrInvalidGUID, len(b))
	}
	copy(g[:], b)
	return g, nil
}

// GUIDDN returns the AD GUID binding form "<GUID=hex>" where hex is the 32
// hex digits of the raw objectGUID bytes in stored order (not the dashed
// string order). Assumption: verify against a real domain controller.
func GUIDDN(g [16]byte) string { return "<GUID=" + hex.EncodeToString(g[:]) + ">" }

// SIDDN returns the AD SID binding form "<SID=S-1-5-...>".
func SIDDN(sid SID) string { return "<SID=" + sid.String() + ">" }

// SID is a security identifier with revision 1.
type SID struct {
	authority uint64 // 48 bits
	subs      []uint32
}

// NewSID creates a SID from a 48-bit identifier authority and up to 15
// sub-authorities.
func NewSID(authority uint64, subs ...uint32) (SID, error) {
	if authority >= 1<<48 || len(subs) > maxSubAuthorities {
		return SID{}, fmt.Errorf("%w: authority or sub-authority count out of range", ErrInvalidSID)
	}
	return SID{authority: authority, subs: append([]uint32(nil), subs...)}, nil
}

// Authority returns the 48-bit identifier authority.
func (s SID) Authority() uint64 { return s.authority }

// SubAuthorities returns a copy of the sub-authorities.
func (s SID) SubAuthorities() []uint32 { return append([]uint32(nil), s.subs...) }

// RID returns the last sub-authority, if any.
func (s SID) RID() (uint32, bool) {
	if len(s.subs) == 0 {
		return 0, false
	}
	return s.subs[len(s.subs)-1], true
}

// String renders the SID as S-1-<authority>-<sub>... Authorities of 2^32 or
// more use the Microsoft form 0x followed by 12 hex digits.
func (s SID) String() string {
	var b strings.Builder
	b.WriteString("S-1-")
	if s.authority >= 1<<32 {
		fmt.Fprintf(&b, "0x%012x", s.authority)
	} else {
		b.WriteString(strconv.FormatUint(s.authority, 10))
	}
	for _, x := range s.subs {
		b.WriteByte('-')
		b.WriteString(strconv.FormatUint(uint64(x), 10))
	}
	return b.String()
}

// Bytes returns the binary form used by objectSid: revision, sub-authority
// count, 6-byte big-endian authority, then little-endian sub-authorities.
func (s SID) Bytes() []byte {
	out := make([]byte, 8+4*len(s.subs))
	out[0] = 1
	out[1] = byte(len(s.subs) & math.MaxUint8) // at most maxSubAuthorities
	var authority [8]byte
	binary.BigEndian.PutUint64(authority[:], s.authority)
	copy(out[2:8], authority[2:]) // the low 48 bits, big-endian
	for i, x := range s.subs {
		binary.LittleEndian.PutUint32(out[8+4*i:], x)
	}
	return out
}

// ParseSIDBytes decodes the binary objectSid form. The length must match the
// sub-authority count exactly and the revision must be 1.
func ParseSIDBytes(b []byte) (SID, error) {
	if len(b) < 8 || b[0] != 1 || int(b[1]) > maxSubAuthorities || len(b) != 8+4*int(b[1]) {
		return SID{}, fmt.Errorf("%w: malformed binary SID (%d bytes)", ErrInvalidSID, len(b))
	}
	n := int(b[1])
	sid := SID{authority: uint64(binary.BigEndian.Uint16(b[2:4]))<<32 | uint64(binary.BigEndian.Uint32(b[4:8]))}
	for i := range n {
		sid.subs = append(sid.subs, binary.LittleEndian.Uint32(b[8+4*i:]))
	}
	return sid, nil
}

// FormatSID converts a binary objectSid value to its S-1-... string form.
func FormatSID(b []byte) (string, error) {
	sid, err := ParseSIDBytes(b)
	if err != nil {
		return "", err
	}
	return sid.String(), nil
}

// canonicalUint parses a decimal number without sign or leading zeros.
func canonicalUint(s string, bits int) (uint64, bool) {
	v, err := strconv.ParseUint(s, 10, bits)
	if err != nil || s != strconv.FormatUint(v, 10) {
		return 0, false
	}
	return v, true
}

// ParseSID parses the S-1-... string form. The revision must be 1, numbers
// must be canonical decimal, an authority of 2^32 or more must be written as
// 0x plus 12 hex digits, and at most 15 sub-authorities are accepted.
func ParseSID(s string) (SID, error) {
	bad := fmt.Errorf("%w: %q", ErrInvalidSID, clip(s))
	if len(s) > maxSIDLength {
		return SID{}, bad
	}
	parts := strings.Split(s, "-")
	if len(parts) < 3 || len(parts) > 3+maxSubAuthorities || parts[0] != "S" || parts[1] != "1" {
		return SID{}, bad
	}
	var sid SID
	if hexPart, ok := strings.CutPrefix(parts[2], "0x"); ok {
		raw, err := hex.DecodeString(hexPart)
		if err != nil || len(raw) != 6 {
			return SID{}, bad
		}
		for _, c := range raw {
			sid.authority = sid.authority<<8 | uint64(c)
		}
		if sid.authority < 1<<32 || strings.ToLower(hexPart) != hexPart {
			return SID{}, bad
		}
	} else {
		v, ok := canonicalUint(parts[2], 32)
		if !ok {
			return SID{}, bad
		}
		sid.authority = v
	}
	for _, p := range parts[3:] {
		v, ok := canonicalUint(p, 32)
		if !ok {
			return SID{}, bad
		}
		sid.subs = append(sid.subs, uint32(v&math.MaxUint32)) // parsed with 32 bits, so nothing is lost
	}
	return sid, nil
}
