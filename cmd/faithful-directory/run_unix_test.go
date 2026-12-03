// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/faithful-oversight/faithful-directory/internal/config"
	"github.com/faithful-oversight/faithful-directory/internal/server"
)

// mountedKey lays out a Kubernetes- or certbot-style mount: the key at
// <dir>/k.pem is a symlink to a file inside <dir>/archive, with the given mode.
func mountedKey(t *testing.T, keyMode os.FileMode) (cert, key, archive string) {
	t.Helper()
	dir := t.TempDir()
	cert, key = writeCert(t, dir, keyMode)
	archive = filepath.Join(dir, "archive")
	if err := os.Mkdir(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(archive, "privkey1.pem")
	if err := os.Rename(key, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, key); err != nil {
		t.Fatal(err)
	}
	return cert, key, archive
}

func tlsConfigJSON(cert, key string, trusted ...string) string {
	dirs := make([]string, len(trusted))
	for i, d := range trusted {
		dirs[i] = quoteJSON(d)
	}
	return `{"tls":{"cert_file":` + quoteJSON(cert) + `,"key_file":` + quoteJSON(key) + `},"secrets":{"trusted_dirs":[` + strings.Join(dirs, ",") + `]}}`
}

// FD-PR1-04: --check-config must apply the same trusted-directory policy as
// start-up. A symlinked key inside a trusted mount is accepted by both.
func TestCheckConfigAcceptsTrustedSymlinkedKey(t *testing.T) {
	cert, key, archive := mountedKey(t, 0o600)
	path := writeConfig(t, tlsConfigJSON(cert, key, archive))

	code, _, stderr := runArgs(t, nil, "--config", path, "--check-config", "--dev-allow-log-audit")
	if code != exitOK {
		t.Fatalf("--check-config refused a trusted symlinked key: code %d stderr %q", code, stderr)
	}

	// Start-up builds its reloader through the same path and agrees.
	cfg, err := config.Load(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Audit.AllowNonDurable = true // the log-only sink is the only one wired in
	if _, err := server.New(server.Options{Config: cfg}); err != nil {
		t.Errorf("start-up refused what --check-config accepted: %v", err)
	}
}

func TestCheckConfigRejectsUntrustedSymlinkedKey(t *testing.T) {
	cert, key, archive := mountedKey(t, 0o600)

	cases := map[string]struct {
		trusted []string
		want    string
	}{
		"no trusted directories":             {nil, "symbolic link"},
		"link resolves outside trusted dirs": {[]string{t.TempDir()}, "outside"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			path := writeConfig(t, tlsConfigJSON(cert, key, tc.trusted...))
			code, _, stderr := runArgs(t, nil, "--config", path, "--check-config")
			if code == exitOK || !strings.Contains(stderr, tc.want) {
				t.Errorf("code %d, want failure mentioning %q; stderr %q", code, tc.want, stderr)
			}
		})
	}

	// A trusted directory that only shares a name prefix with the real
	// directory must not count as containing it.
	sibling := archive + "-other"
	if err := os.Mkdir(sibling, 0o700); err != nil {
		t.Fatal(err)
	}
	path := writeConfig(t, tlsConfigJSON(cert, key, sibling))
	if code, _, stderr := runArgs(t, nil, "--config", path, "--check-config"); code == exitOK {
		t.Errorf("sibling directory treated as trusted; stderr %q", stderr)
	}
}

func TestCheckConfigRejectsUnsafePermissionsBehindTrustedSymlink(t *testing.T) {
	cert, key, archive := mountedKey(t, 0o644)
	path := writeConfig(t, tlsConfigJSON(cert, key, archive))
	code, _, stderr := runArgs(t, nil, "--config", path, "--check-config")
	if code != exitConfigInvalid || !strings.Contains(stderr, "tls.key_file") {
		t.Errorf("code %d stderr %q", code, stderr)
	}
}
