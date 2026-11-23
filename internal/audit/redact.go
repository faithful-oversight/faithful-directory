// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// DefaultMaxValueBytes is the longest change value kept verbatim (spec section 3.3).
const DefaultMaxValueBytes = 4096

// minKeyBytes is the shortest HMAC key accepted for fingerprints and pseudonyms.
const minKeyBytes = 32

var keyIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Domain separation strings keep a fingerprint from being usable as a
// pseudonym or a signature input, even if an operator reuses a key.
const (
	domainFingerprint = "fd.audit.fingerprint.v1\x00"
	domainPseudonym   = "fd.audit.pseudonym.v1\x00"
)

func hmacSHA256Hex(key []byte, domain string, data []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(domain))
	m.Write(data)
	return hex.EncodeToString(m.Sum(nil))
}

// RedactorOptions configures a Redactor.
type RedactorOptions struct {
	// SecretAttributes are attribute names (case-insensitive) added to the
	// default secret set.
	SecretAttributes []string
	// ReplaceDefaults makes SecretAttributes the whole set. Use with care:
	// dropping a default removes a safety net.
	ReplaceDefaults bool
	// FingerprintKey enables keyed fingerprints of redacted values. It must be
	// at least 32 bytes and must come from the deployment's key store.
	FingerprintKey []byte
	// FingerprintKeyID names the key, so fingerprints from different keys are
	// never compared by mistake. Required when FingerprintKey is set.
	FingerprintKeyID string
	// MaxValueBytes overrides DefaultMaxValueBytes.
	MaxValueBytes int
}

// Redactor enforces spec section 3.3: secret attributes are redacted, with an
// optional keyed fingerprint, and long values are truncated with a SHA-256.
type Redactor struct {
	secret map[string]struct{}
	key    []byte
	keyID  string
	max    int
}

// NewRedactor validates opts and returns a Redactor.
func NewRedactor(opts RedactorOptions) (*Redactor, error) {
	r := &Redactor{secret: map[string]struct{}{}, max: opts.MaxValueBytes}
	if r.max <= 0 {
		r.max = DefaultMaxValueBytes
	}
	if !opts.ReplaceDefaults {
		for _, a := range DefaultSecretAttributes() {
			r.secret[strings.ToLower(a)] = struct{}{}
		}
	}
	for _, a := range opts.SecretAttributes {
		r.secret[strings.ToLower(a)] = struct{}{}
	}
	if len(opts.FingerprintKey) > 0 {
		if len(opts.FingerprintKey) < minKeyBytes {
			return nil, fmt.Errorf("audit: fingerprint key must be at least %d bytes", minKeyBytes)
		}
		if !keyIDRe.MatchString(opts.FingerprintKeyID) {
			return nil, errors.New("audit: fingerprint key id must match [A-Za-z0-9._-]{1,64}")
		}
		r.key = append([]byte(nil), opts.FingerprintKey...)
		r.keyID = opts.FingerprintKeyID
	}
	return r, nil
}

// DefaultRedactor returns a Redactor with the default secret set, no
// fingerprints and the default truncation limit.
func DefaultRedactor() *Redactor {
	r, _ := NewRedactor(RedactorOptions{}) // cannot fail without a key
	return r
}

// IsSecretAttribute reports whether name is in the secret set.
func (r *Redactor) IsSecretAttribute(name string) bool {
	_, ok := r.secret[strings.ToLower(name)]
	return ok
}

// Apply returns a safe copy of c. When forceSecret is set, or the attribute is
// in the secret set, or c is already marked redacted, every value is dropped.
func (r *Redactor) Apply(c Change, forceSecret bool) (Change, error) {
	if forceSecret || c.Redacted || r.IsSecretAttribute(c.Attribute) {
		out := Change{Attribute: c.Attribute, Operation: c.Operation, Redacted: true}
		if r.key != nil {
			v := c.After
			if v == nil {
				v = c.Before
			}
			if v != nil {
				canon, err := CanonicalJSON(v)
				if err != nil {
					return Change{}, fmt.Errorf("audit: fingerprinting %q: %w", c.Attribute, err)
				}
				out.Fingerprint = "hmac-sha256:" + r.keyID + ":" + hmacSHA256Hex(r.key, domainFingerprint, canon)
			}
		}
		return out, nil
	}
	out := Change{Attribute: c.Attribute, Operation: c.Operation}
	var err error
	var bt, at bool
	if out.Before, bt, out.BeforeSHA256, err = r.limit(c.Before); err != nil {
		return Change{}, fmt.Errorf("audit: change %q before: %w", c.Attribute, err)
	}
	if out.After, at, out.AfterSHA256, err = r.limit(c.After); err != nil {
		return Change{}, fmt.Errorf("audit: change %q after: %w", c.Attribute, err)
	}
	out.Truncated = bt || at
	return out, nil
}

// limit truncates v when it exceeds the byte limit. A string is cut on a rune
// boundary and hashed as raw bytes; any other value is replaced by a prefix of
// its canonical JSON text, hashed as that canonical text.
func (r *Redactor) limit(v any) (out any, truncated bool, sum string, err error) {
	if v == nil {
		return nil, false, "", nil
	}
	var full string
	if s, ok := v.(string); ok {
		full = s
	} else {
		canon, cerr := CanonicalJSON(v)
		if cerr != nil {
			return nil, false, "", cerr
		}
		if len(canon) <= r.max {
			return v, false, "", nil
		}
		full = string(canon)
	}
	if len(full) <= r.max {
		return full, false, "", nil
	}
	h := sha256.Sum256([]byte(full))
	cut := r.max
	for cut > 0 && !utf8.RuneStart(full[cut]) {
		cut--
	}
	return full[:cut], true, hex.EncodeToString(h[:]), nil
}
