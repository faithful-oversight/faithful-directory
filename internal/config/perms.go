// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"io"
	"os"
	"runtime"
)

// maxSecretBytes bounds ReadSecretFile.
const maxSecretBytes = 64 << 10

// CheckSecretFilePerms verifies that path is a regular file that is not
// accessible by group or others. On Windows it does nothing: file ACLs are
// not inspected, so deployments must restrict them separately.
func CheckSecretFilePerms(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat secret file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%s has mode %04o; group and world access must be removed (chmod 0600)", path, perm)
	}
	return nil
}

// checkNotWritableByOthers rejects files that group or others can modify.
func checkNotWritableByOthers(path string, fi os.FileInfo) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("%s has mode %04o; it must not be writable by group or others", path, perm)
	}
	return nil
}

// ReadSecretFile reads a secret from a file after checking its permissions.
// Trailing newlines are trimmed. The caller owns the returned slice and
// should avoid logging it.
func ReadSecretFile(path string) ([]byte, error) {
	if err := CheckSecretFilePerms(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path) // #nosec G304 -- operator-supplied path, permissions verified above
	if err != nil {
		return nil, fmt.Errorf("open secret file: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxSecretBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read secret file: %w", err)
	}
	if len(b) > maxSecretBytes {
		return nil, fmt.Errorf("secret file %s exceeds %d bytes", path, maxSecretBytes)
	}
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b, nil
}
