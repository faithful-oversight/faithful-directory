// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// withDeadline fails the test instead of hanging when f blocks.
func withDeadline(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("call blocked on a FIFO")
	}
}

func TestRound2FIFONeverBlocks(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	withDeadline(t, func() {
		if _, err := Load(fifo, nil); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("FIFO config accepted or wrong error: %v", err)
		}
	})
	withDeadline(t, func() {
		if _, err := ReadSecretFile(fifo); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("FIFO secret accepted or wrong error: %v", err)
		}
	})
	withDeadline(t, func() {
		if err := CheckSecretFilePerms(fifo); err == nil {
			t.Error("FIFO secret passed the permission check")
		}
	})
	// A config naming a FIFO as its TLS key must fail validation, not hang.
	withDeadline(t, func() {
		_, err := decode(t, `{"server":{"tls_cert_file":`+quote(fifo)+`,"tls_key_file":`+quote(fifo)+`}}`)
		if err == nil {
			t.Error("config naming a FIFO key accepted")
		}
	})
}

func TestRound2RegularFilesStillReadable(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "s", "value\n", 0o600)
	b, err := ReadSecretFile(p)
	if err != nil || string(b) != "value" {
		t.Fatalf("ReadSecretFile = %q, %v", b, err)
	}
}

func TestRound2HardLinkedSecretRejected(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "s", "x", 0o600)
	if err := os.Link(p, filepath.Join(dir, "alias")); err != nil {
		t.Skipf("hard links unsupported: %v", err)
	}
	for name, f := range map[string]func() error{
		"read":  func() error { _, err := ReadSecretFile(p); return err },
		"check": func() error { return CheckSecretFilePerms(p) },
	} {
		err := f()
		if err == nil || !strings.Contains(err.Error(), "hard links") || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: hard-linked secret accepted or wrong error: %v", name, err)
		}
	}
	// Configuration files may be hard linked; only secrets are strict.
	c := writeFile(t, dir, "c.json", `{"server":{"dev_mode":true}}`, 0o600)
	if err := os.Link(c, filepath.Join(dir, "c2.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(c, nil); err != nil {
		t.Errorf("hard-linked config rejected: %v", err)
	}
}

func TestRound2WorldWritableParentRejected(t *testing.T) {
	base := t.TempDir()
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	p := writeFile(t, open, "s", "x", 0o600)
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	for _, f := range []func() error{
		func() error { _, err := ReadSecretFile(p); return err },
		func() error { return CheckSecretFilePerms(p) },
	} {
		if err := f(); err == nil || !strings.Contains(err.Error(), "world-writable") || !errors.Is(err, ErrInvalid) {
			t.Errorf("secret in a world-writable directory accepted: %v", err)
		}
	}
	// The sticky bit (as on /tmp) makes the directory acceptable.
	if err := os.Chmod(open, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(p); err != nil {
		t.Errorf("secret in a sticky directory rejected: %v", err)
	}
	// Group-writable (not world-writable) parents stay acceptable.
	if err := os.Chmod(open, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(p); err != nil {
		t.Errorf("secret in a group-writable directory rejected: %v", err)
	}
	// A world-writable parent does not matter for the (non-strict) config file.
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	c := writeFile(t, open, "c.json", `{"server":{"dev_mode":true}}`, 0o600)
	if _, err := Load(c, nil); err != nil {
		t.Errorf("config in a world-writable directory rejected: %v", err)
	}
}
