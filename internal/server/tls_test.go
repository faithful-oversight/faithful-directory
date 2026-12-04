// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/faithful-oversight/faithful-directory/internal/config"
	"github.com/faithful-oversight/faithful-directory/internal/logging"
)

func newReloader(t *testing.T, dir string, clk *fakeClock, sink AuditSink) (*CertReloader, *syncBuffer) {
	t.Helper()
	logs := &syncBuffer{}
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	rl, err := NewCertReloader(cert, key, 30*time.Second, ReloaderOptions{
		Clock: clk.Now, Logger: logging.New(logging.Options{Writer: logs}), Audit: sink,
	})
	if err != nil {
		t.Fatal(err)
	}
	return rl, logs
}

func serialOf(t *testing.T, rl *CertReloader) string {
	t.Helper()
	c, err := rl.GetCertificate(nil)
	rl.flushAudit() // reload events are delivered in the background
	if err != nil || c == nil || c.Leaf == nil {
		t.Fatalf("GetCertificate: %v %v", c, err)
	}
	return c.Leaf.SerialNumber.String()
}

func TestCertReloaderHotReload(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	writeCertPair(t, dir, 1, time.Now().Add(90*24*time.Hour))
	clk, sink := newClock(), &recSink{}
	rl, _ := newReloader(t, dir, clk, sink)

	if got := serialOf(t, rl); got != "1" {
		t.Fatalf("initial serial %s", got)
	}
	writeCertPair(t, dir, 2, time.Now().Add(90*24*time.Hour)) // renewal
	if got := serialOf(t, rl); got != "1" {
		t.Errorf("reload must wait for the interval, got serial %s", got)
	}
	clk.Advance(31 * time.Second)
	if got := serialOf(t, rl); got != "2" {
		t.Errorf("renewed certificate not picked up, serial %s", got)
	}
	ev := sink.byAction(ActionTLSReload)
	if len(ev) != 1 || ev[0].Status != StatusSuccess || ev[0].Attrs["serial"] != "2" || ev[0].Time.IsZero() {
		t.Errorf("audit = %+v", ev)
	}
	for k, v := range ev[0].Attrs {
		if strings.Contains(strings.ToLower(k+v), "private") {
			t.Errorf("audit attr leaks key material: %s=%s", k, v)
		}
	}
	// Unchanged files: no further events.
	clk.Advance(time.Minute)
	serialOf(t, rl)
	if n := len(sink.byAction(ActionTLSReload)); n != 1 {
		t.Errorf("unchanged files produced %d reload events", n)
	}
}

func TestCertReloaderKeepsOldOnBadReload(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	writeCertPair(t, dir, 1, time.Now().Add(90*24*time.Hour))
	clk, sink := newClock(), &recSink{}
	rl, logs := newReloader(t, dir, clk, sink)

	// Mismatched pair: new cert, old key (a renewal caught between two file writes).
	oldKey, err := os.ReadFile(filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	writeCertPair(t, dir, 2, time.Now().Add(90*24*time.Hour))
	atomicWrite(t, filepath.Join(dir, "key.pem"), oldKey, 0o600)
	clk.Advance(31 * time.Second)
	if got := serialOf(t, rl); got != "1" {
		t.Errorf("mismatched pair replaced working certificate: %s", got)
	}
	if ev := sink.byAction(ActionTLSReload); len(ev) != 1 || ev[0].Status != StatusFailure || ev[0].StatusCode != "reload_failed" {
		t.Errorf("audit = %+v", ev)
	}
	if !strings.Contains(logs.String(), "reload failed") {
		t.Errorf("failure not logged: %s", logs.String())
	}

	// The matching key lands: the next check succeeds (stamps were not advanced on failure).
	writeCertPair(t, dir, 2, time.Now().Add(90*24*time.Hour))
	clk.Advance(31 * time.Second)
	if got := serialOf(t, rl); got != "2" {
		t.Errorf("recovery failed: serial %s", got)
	}

	// Garbage certificate.
	atomicWrite(t, filepath.Join(dir, "cert.pem"), []byte("not pem"), 0o644)
	clk.Advance(31 * time.Second)
	if got := serialOf(t, rl); got != "2" {
		t.Errorf("garbage replaced certificate: %s", got)
	}

	// Loosened key permissions are refused on reload.
	writeCertPair(t, dir, 3, time.Now().Add(90*24*time.Hour))
	if err := os.Chmod(filepath.Join(dir, "key.pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	clk.Advance(31 * time.Second)
	if got := serialOf(t, rl); got != "2" {
		t.Errorf("world-readable key accepted on reload: %s", got)
	}

	// Files removed entirely: keep serving.
	if err := os.Remove(filepath.Join(dir, "cert.pem")); err != nil {
		t.Fatal(err)
	}
	clk.Advance(31 * time.Second)
	if got := serialOf(t, rl); got != "2" {
		t.Errorf("missing file dropped certificate: %s", got)
	}
}

func TestNewCertReloaderErrors(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	if _, err := NewCertReloader(filepath.Join(dir, "no"), filepath.Join(dir, "no"), time.Second, ReloaderOptions{}); err == nil {
		t.Error("missing files accepted")
	}
	cert, key, _ := writeCertPair(t, dir, 1, time.Now().Add(time.Hour))
	if err := os.Chmod(key, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := NewCertReloader(cert, key, time.Second, ReloaderOptions{}); err == nil || !strings.Contains(err.Error(), "tls key file") {
		t.Errorf("loose key permissions: %v", err)
	}
	if err := os.Chmod(key, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewCertReloader(cert, filepath.Join(dir, "other.pem"), time.Second, ReloaderOptions{}); err == nil {
		t.Error("missing key accepted")
	}
	// cert present, key present, pair mismatched.
	other := t.TempDir()
	_, key2, _ := writeCertPair(t, other, 9, time.Now().Add(time.Hour))
	if _, err := NewCertReloader(cert, key2, time.Second, ReloaderOptions{}); err == nil {
		t.Error("mismatched pair accepted")
	}
	// Defaults (clock, logger, audit) are filled in.
	rl, err := NewCertReloader(cert, key, time.Second, ReloaderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rl.GetCertificate(nil); err != nil {
		t.Error(err)
	}
}

func TestCertReloaderWarnsOnNearExpiry(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	// Expiry is measured on the reloader's clock, so the certificate's expiry
	// is anchored to that same injected clock, not the wall clock.
	clk := newClock()
	writeCertPair(t, dir, 1, clk.Now().Add(48*time.Hour))
	_, logs := newReloader(t, dir, clk, nil)
	if !strings.Contains(logs.String(), "expires soon") {
		t.Errorf("no expiry warning: %s", logs.String())
	}
}

func TestCertReloaderSinkFailureIsLogged(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	writeCertPair(t, dir, 1, time.Now().Add(90*24*time.Hour))
	clk := newClock()
	sink := &recSink{}
	rl, logs := newReloader(t, dir, clk, sink)
	sink.err = os.ErrClosed
	writeCertPair(t, dir, 2, time.Now().Add(90*24*time.Hour))
	clk.Advance(time.Minute)
	if got := serialOf(t, rl); got != "2" {
		t.Errorf("serial %s", got)
	}
	if !strings.Contains(logs.String(), "audit sink failed") {
		t.Errorf("sink failure not logged: %s", logs.String())
	}
}

func TestTLSConfigIsModern(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	writeCertPair(t, dir, 1, time.Now().Add(time.Hour))
	rl, _ := newReloader(t, dir, newClock(), nil)

	c12 := NewTLSConfig(config.TLSConfig{MinVersion: "1.2"}, rl)
	if c12.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %x", c12.MinVersion)
	}
	if NewTLSConfig(config.TLSConfig{MinVersion: "1.3"}, rl).MinVersion != tls.VersionTLS13 {
		t.Error("1.3 minimum not honored")
	}
	if len(c12.CipherSuites) == 0 {
		t.Fatal("no cipher suites")
	}
	insecure := map[uint16]bool{}
	for _, s := range tls.InsecureCipherSuites() {
		insecure[s.ID] = true
	}
	for _, id := range c12.CipherSuites {
		name := tls.CipherSuiteName(id)
		if insecure[id] || !strings.HasPrefix(name, "TLS_ECDHE_") ||
			(!strings.Contains(name, "GCM") && !strings.Contains(name, "CHACHA20")) {
			t.Errorf("cipher %s is not ECDHE+AEAD", name)
		}
	}
	if c12.GetCertificate == nil || len(c12.Certificates) != 0 {
		t.Error("certificates must be served through GetCertificate")
	}
	if len(c12.NextProtos) != 2 || c12.NextProtos[0] != "h2" {
		t.Errorf("NextProtos = %v", c12.NextProtos)
	}
	// The returned config must not alias the package allow-list.
	c12.CipherSuites[0] = 0
	if cipherSuites[0] == 0 {
		t.Error("cipher suite list aliased")
	}
}

// TestReviewCertReloaderRefusesSymlinkedKey covers review finding 15 for the
// TLS private key, both at start-up and on reload.
func TestReviewCertReloaderRefusesSymlinkedKey(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	cert, key, _ := writeCertPair(t, dir, 1, time.Now().Add(time.Hour))
	realKey := filepath.Join(dir, "target.key")
	if err := os.Rename(key, realKey); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realKey, key); err != nil {
		t.Fatal(err)
	}
	if _, err := NewCertReloader(cert, key, time.Second, ReloaderOptions{}); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlinked key accepted: %v", err)
	}

	// On reload: a regular key is swapped for a symlink; the old cert stays.
	dir2 := t.TempDir()
	writeCertPair(t, dir2, 1, time.Now().Add(90*24*time.Hour))
	clk := newClock()
	rl, _ := newReloader(t, dir2, clk, nil)
	_, key2, _ := writeCertPair(t, t.TempDir(), 2, time.Now().Add(90*24*time.Hour))
	target := filepath.Join(dir2, "target.key")
	if err := os.Rename(key2, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir2, "key.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir2, "key.pem")); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)
	if got := serialOf(t, rl); got != "1" {
		t.Errorf("symlinked key replaced the certificate: serial %s", got)
	}
}

// A certbot-style layout (key.pem is a link into a "live" directory) loads only
// when that directory is in secrets.trusted_dirs.
func TestCertReloaderSymlinkedKeyNeedsTrustedDir(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	cert, key, _ := writeCertPair(t, dir, 1, time.Now().Add(90*24*time.Hour))
	archive := filepath.Join(dir, "archive")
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
	if _, err := NewCertReloader(cert, key, time.Second, ReloaderOptions{}); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("symlinked key accepted without trusted dirs: %v", err)
	}
	if _, err := NewCertReloader(cert, key, time.Second, ReloaderOptions{TrustedDirs: []string{t.TempDir()}}); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Errorf("symlinked key accepted outside trusted dirs: %v", err)
	}
	if _, err := NewCertReloader(cert, key, time.Second, ReloaderOptions{TrustedDirs: []string{archive}}); err != nil {
		t.Errorf("symlinked key refused inside a trusted dir: %v", err)
	}
}
