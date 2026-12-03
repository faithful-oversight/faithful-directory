// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// SchemaCheckpointV1 is the value of Checkpoint.Schema.
const SchemaCheckpointV1 = "fd.audit.checkpoint.v1"

// AlgEd25519 is the only signature algorithm in phase 0.
const AlgEd25519 = "Ed25519"

// checkpointDomain separates checkpoint signatures from every other use of the key.
const checkpointDomain = SchemaCheckpointV1 + "\n"

// Signer signs checkpoints. Implementations may wrap an HSM or KMS; the
// ledger never needs the private key itself. Sign must be safe for concurrent use.
type Signer interface {
	// KeyID names the key; it is recorded in events and checkpoints.
	KeyID() string
	// PublicKey returns the verification key.
	PublicKey() ed25519.PublicKey
	// Sign returns an Ed25519 signature over msg.
	Sign(ctx context.Context, msg []byte) ([]byte, error)
}

type ed25519Signer struct {
	id   string
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

// NewEd25519Signer returns a Signer that keeps the private key in memory.
// Use it for tests and for deployments without an HSM.
func NewEd25519Signer(keyID string, priv ed25519.PrivateKey) (Signer, error) {
	if !keyIDRe.MatchString(keyID) {
		return nil, errors.New("audit: signing key id must match [A-Za-z0-9._-]{1,64}")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("audit: invalid Ed25519 private key")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("audit: private key has no Ed25519 public key")
	}
	return &ed25519Signer{id: keyID, priv: append(ed25519.PrivateKey(nil), priv...), pub: pub}, nil
}

func (s *ed25519Signer) KeyID() string { return s.id }

func (s *ed25519Signer) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), s.pub...)
}

func (s *ed25519Signer) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return ed25519.Sign(s.priv, msg), nil
}

// Checkpoint is a signed statement that the ledger held the given hash at the
// given sequence number. Checkpoints form their own chain through
// PrevCheckpointID so a deleted one is noticed.
type Checkpoint struct {
	Schema           string    `json:"schema"`
	CheckpointID     string    `json:"checkpoint_id"`
	PrevCheckpointID string    `json:"prev_checkpoint_id,omitempty"`
	Seq              uint64    `json:"seq"`
	Hash             string    `json:"hash"`
	Time             time.Time `json:"time"`
	KeyID            string    `json:"key_id"`
	Alg              string    `json:"alg"`
	Signature        string    `json:"signature"`
}

// SigningBytes returns the exact bytes that are signed: the domain tag, a
// newline, then the canonical JSON of every field except the signature.
func (c Checkpoint) SigningBytes() ([]byte, error) {
	unsigned := c
	unsigned.Signature = ""
	g, err := toGeneric(unsigned)
	if err != nil {
		return nil, err
	}
	m, _ := g.(map[string]any)
	delete(m, "signature")
	var buf bytes.Buffer
	buf.WriteString(checkpointDomain)
	if err := writeCanonical(&buf, m); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCanonical, err)
	}
	return buf.Bytes(), nil
}

// signed returns a copy of c with Signature filled in using s.
func (c Checkpoint) signed(ctx context.Context, s Signer) (Checkpoint, error) {
	msg, err := c.SigningBytes()
	if err != nil {
		return Checkpoint{}, err
	}
	sig, err := s.Sign(ctx, msg)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("audit: signing checkpoint: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return Checkpoint{}, errors.New("audit: signer returned a signature of the wrong length")
	}
	c.Signature = base64.RawURLEncoding.EncodeToString(sig)
	return c, nil
}

// VerifySignature checks the checkpoint's signature against pub. The
// signature must be in canonical base64url form.
func (c Checkpoint) VerifySignature(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("audit: invalid Ed25519 public key")
	}
	if c.Alg != AlgEd25519 {
		return errors.New("audit: unsupported signature algorithm")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(c.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("audit: malformed signature")
	}
	msg, err := c.SigningBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, sig) {
		return errors.New("audit: signature does not verify")
	}
	return nil
}

// ParseCheckpoint decodes one checkpoint strictly.
func ParseCheckpoint(data []byte) (Checkpoint, error) {
	var c Checkpoint
	if err := decodeStrict(data, &c); err != nil {
		return Checkpoint{}, err
	}
	return c, nil
}

func marshalCheckpoint(c Checkpoint) ([]byte, error) { return json.Marshal(c) }
