// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// maxConfigBytes bounds the size of a configuration file.
const maxConfigBytes = 1 << 20

// Load reads the configuration file at path, applies FD_ overrides from
// environ (normally os.Environ()), and validates the result. The file must
// not be writable by group or others (Unix).
func Load(path string, environ []string) (*Config, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrMalformed, path)
	}
	if werr := checkNotWritableByOthers(path, fi); werr != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, werr)
	}
	f, err := os.Open(path) // #nosec G304 -- operator-supplied config path
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	defer func() { _ = f.Close() }()

	cfg, err := Decode(f, environ)
	if cfg != nil {
		cfg.Meta.Source = path
	}
	return cfg, err
}

// Decode reads JSON configuration from r, applies overrides from environ and
// validates. The returned Config is non-nil only on success.
func Decode(r io.Reader, environ []string) (*Config, error) {
	data, err := readLimited(r)
	if err != nil {
		return nil, err
	}

	inline, err := scanJSON(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if len(inline) > 0 {
		// Reported before strict decoding so the operator sees the real
		// reason, not an "unknown field" error. Values are never echoed.
		envProblems, _ := applyEnv(&Config{}, environ)
		return nil, &ValidationError{Problems: append(inline, envProblems...)}
	}

	cfg := Defaults()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}

	envProblems, envWarnings := applyEnv(&cfg, environ)
	if len(envProblems) > 0 {
		return nil, &ValidationError{Problems: envProblems}
	}

	if cfg.NodeID == "" {
		host, herr := os.Hostname()
		if herr != nil {
			host = ""
		}
		cfg.NodeID = SanitizeNodeID(host)
	}
	if verr := cfg.Validate(); verr != nil {
		return nil, verr
	}

	cfg.Meta.Warnings = append(cfg.Warnings(), envWarnings...)
	effective, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: encode: %w", ErrMalformed, err)
	}
	sum := sha256.Sum256(effective)
	cfg.Meta.Digest = hex.EncodeToString(sum[:])
	return &cfg, nil
}

// readLimited reads at most maxConfigBytes from r.
func readLimited(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read: %w", ErrMalformed, err)
	}
	if len(data) > maxConfigBytes {
		return nil, fmt.Errorf("%w: file exceeds %d bytes", ErrMalformed, maxConfigBytes)
	}
	return data, nil
}
