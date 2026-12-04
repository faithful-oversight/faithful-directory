// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"regexp"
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
			r.secret[NormalizeAttribute(a)] = struct{}{}
		}
	}
	for _, a := range opts.SecretAttributes {
		r.secret[NormalizeAttribute(a)] = struct{}{}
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
	_, ok := r.secret[NormalizeAttribute(name)]
	return ok || CredentialLikeAttribute(name)
}

// Apply returns a safe copy of c. When forceSecret is set, or the attribute is
// in the secret set, or c is already marked redacted, every value is dropped.
func (r *Redactor) Apply(c Change, forceSecret bool) (Change, error) {
	return r.apply(c, forceSecret, true)
}

// apply is Apply with a choice about truncation. Build passes false and
// truncates last, after secrets are replaced and characters escaped, so that
// the text it cuts and hashes is the text it stores.
func (r *Redactor) apply(c Change, forceSecret, cut bool) (Change, error) {
	if forceSecret || c.Redacted || r.IsSecretAttribute(c.Attribute) {
		out := Change{Attribute: c.Attribute, Operation: c.Operation, Redacted: true}
		if r.key != nil {
			v := c.After
			if isNilValue(v) {
				v = c.Before
			}
			if !isNilValue(v) {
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
	if out.Before, bt, out.BeforeSHA256, err = r.limit(c.Before, cut); err != nil {
		return Change{}, fmt.Errorf("audit: change %q before: %w", c.Attribute, err)
	}
	if out.After, at, out.AfterSHA256, err = r.limit(c.After, cut); err != nil {
		return Change{}, fmt.Errorf("audit: change %q after: %w", c.Attribute, err)
	}
	out.Truncated = bt || at
	return out, nil
}

// isNilValue reports whether v is nil or a typed nil (a nil pointer, map,
// slice or interface inside an interface), which JSON writes as null and the
// strict reader would then read back as absent.
func isNilValue(v any) bool {
	if v == nil {
		return true
	}
	switch rv := reflect.ValueOf(v); rv.Kind() { //nolint:exhaustive // only the nillable kinds matter
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Interface, reflect.Func, reflect.Chan:
		return rv.IsNil()
	}
	return false
}

// limit truncates v when cut is set and it exceeds the byte limit. A string
// is cut on a rune boundary and hashed as raw bytes; any other value is
// replaced by a prefix of its canonical JSON text, hashed as that canonical
// text. Length is the length of the canonical JSON text, which is what the
// validator counts. Without cut, v is only copied.
func (r *Redactor) limit(v any, cut bool) (out any, truncated bool, sum string, err error) {
	if isNilValue(v) {
		return nil, false, "", nil
	}
	canon, cerr := CanonicalJSON(v)
	if cerr != nil {
		return nil, false, "", cerr
	}
	if !cut || (len(canon) <= r.max+2 && (isString(v) || len(canon) <= r.max)) {
		// An independent copy, in the form a stored value has: a caller
		// that keeps and changes its map or slice cannot change the event.
		cp, cerr := toGeneric(v)
		if cerr != nil {
			return nil, false, "", cerr
		}
		return cp, false, "", nil
	}
	full := string(canon)
	if s, ok := v.(string); ok {
		full = s
	}
	// An integrity digest of the full value, so a reader can check the cut text
	// against the original. It is not password hashing: secret attributes are
	// dropped in apply before limit runs (TestSecretValuesAreNeverDigested).
	h := sha256.Sum256([]byte(full))
	return cutText(full, r.max), true, hex.EncodeToString(h[:]), nil
}

func isString(v any) bool {
	_, ok := v.(string)
	return ok
}
