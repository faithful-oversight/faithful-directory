// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faithful-oversight/faithful-directory/internal/config"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func skipWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Unix file permission semantics are not available on Windows")
	}
}

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func runArgs(t *testing.T, env []string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(t.Context(), args, env, &out, &errb)
	return code, out.String(), errb.String()
}

func writeCert(t *testing.T, dir string, keyMode os.FileMode) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	cert, key = filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), keyMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(key, keyMode); err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestVersion(t *testing.T) {
	t.Parallel()
	code, out, _ := runArgs(t, nil, "--version")
	if code != exitOK || !strings.HasPrefix(out, "faithful-directory ") || !strings.Contains(out, "commit") {
		t.Errorf("code %d out %q", code, out)
	}
}

func TestUsageErrors(t *testing.T) {
	t.Parallel()
	cases := map[string][]string{
		"unknown flag":    {"--bogus"},
		"no config":       {},
		"extra args":      {"--config", "x", "extra"},
		"check no config": {"--check-config"},
		"bad flag value":  {"--check-config=maybe"},
	}
	for name, args := range cases {
		code, _, stderr := runArgs(t, nil, args...)
		if code != exitUsage {
			t.Errorf("%s: code %d, want %d (stderr %q)", name, code, exitUsage, stderr)
		}
	}
	code, _, stderr := runArgs(t, nil, "-h")
	if code != exitOK || !strings.Contains(stderr, "Exit codes") {
		t.Errorf("help: code %d stderr %q", code, stderr)
	}
}

func TestConfigErrorsMapToExitCodes(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "nope.json")
	if code, _, stderr := runArgs(t, nil, "--config", missing, "--check-config"); code != exitConfigUnreadable || !strings.Contains(stderr, "configuration error") {
		t.Errorf("missing file: %d %q", code, stderr)
	}
	if code, _, _ := runArgs(t, nil, "--config", writeConfig(t, "{"), "--check-config"); code != exitConfigUnreadable {
		t.Errorf("bad JSON: %d", code)
	}
	if code, _, _ := runArgs(t, nil, "--config", writeConfig(t, `{"bogus":1}`), "--check-config"); code != exitConfigUnreadable {
		t.Errorf("unknown field: %d", code)
	}
	code, _, stderr := runArgs(t, nil, "--config", writeConfig(t, "{}"), "--check-config")
	if code != exitConfigInvalid || !strings.Contains(stderr, "TLS is required") {
		t.Errorf("insecure default: %d %q", code, stderr)
	}
	code, _, stderr = runArgs(t, nil, "--config", writeConfig(t, `{"database":{"password":"hunter2"}}`), "--check-config")
	if code != exitConfigInvalid || strings.Contains(stderr, "hunter2") {
		t.Errorf("inline secret: %d %q", code, stderr)
	}
	// Serving mode maps errors the same way.
	if code, _, _ := runArgs(t, nil, "--config", writeConfig(t, "{}")); code != exitConfigInvalid {
		t.Errorf("serve with invalid config: %d", code)
	}
}

func TestCheckConfigDevMode(t *testing.T) {
	t.Parallel()
	path := writeConfig(t, `{"server":{"dev_mode":true},"node_id":"n1","audit":{"allow_non_durable":true}}`)
	code, out, stderr := runArgs(t, nil, "--config", path, "--check-config")
	if code != exitOK {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	if !strings.Contains(stderr, "INSECURE DEVELOPMENT MODE") || !strings.Contains(stderr, "configuration OK") {
		t.Errorf("stderr = %q", stderr)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil || m["node_id"] != "n1" {
		t.Errorf("stdout must be the JSON config: %v %q", err, out)
	}
}

func TestCheckConfigWithTLSIsRedacted(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	cert, key := writeCert(t, dir, 0o600)
	path := writeConfig(t, `{"tls":{"cert_file":`+quoteJSON(cert)+`,"key_file":`+quoteJSON(key)+`},"audit":{"allow_non_durable":true}}`)
	code, out, stderr := runArgs(t, nil, "--config", path, "--check-config")
	if code != exitOK {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	if strings.Contains(out, key) || !strings.Contains(out, "[set]") || !strings.Contains(out, cert) {
		t.Errorf("redaction wrong: %s", out)
	}
	// Via FD_CONFIG and env overrides only.
	code, _, _ = runArgs(t, []string{"FD_CONFIG=" + writeConfig(t, "{}"), "FD_TLS_CERT_FILE=" + cert, "FD_TLS_KEY_FILE=" + key, "FD_AUDIT_ALLOW_NON_DURABLE=true"}, "--check-config")
	if code != exitOK {
		t.Errorf("FD_CONFIG + env: %d", code)
	}
}

func quoteJSON(s string) string { return strconv.Quote(s) }

func TestCheckConfigRejectsUnloadableCertificate(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	cert, key := writeCert(t, dir, 0o600)
	if err := os.WriteFile(cert, []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	path := writeConfig(t, `{"tls":{"cert_file":`+quoteJSON(cert)+`,"key_file":`+quoteJSON(key)+`},"audit":{"allow_non_durable":true}}`)
	code, _, stderr := runArgs(t, nil, "--config", path, "--check-config")
	if code != exitConfigInvalid || !strings.Contains(stderr, "tls") {
		t.Errorf("code %d stderr %q", code, stderr)
	}
}

func TestCheckConfigRejectsLooseKeyPermissions(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	cert, key := writeCert(t, dir, 0o644)
	path := writeConfig(t, `{"tls":{"cert_file":`+quoteJSON(cert)+`,"key_file":`+quoteJSON(key)+`},"audit":{"allow_non_durable":true}}`)
	code, _, stderr := runArgs(t, nil, "--config", path, "--check-config")
	if code != exitConfigInvalid || !strings.Contains(stderr, "tls.key_file") {
		t.Errorf("code %d stderr %q", code, stderr)
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := listenLocal(t)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
}

func TestServeAndShutdown(t *testing.T) {
	t.Parallel()
	addr := freeAddr(t)
	path := writeConfig(t, `{"server":{"dev_mode":true,"listen":"`+addr+`"},"node_id":"n1","logging":{"level":"debug"},"audit":{"allow_non_durable":true}}`)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var out bytes.Buffer
	errb := &lockedBuffer{}
	done := make(chan int, 1)
	go func() { done <- run(ctx, []string{"--config", path}, nil, &out, errb) }()

	var err error
	var resp *http.Response
	for range 100 {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/version", http.NoBody)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if resp, err = http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("server did not come up: %v\n%s", err, errb.String())
	}
	cancel()
	select {
	case code := <-done:
		if code != exitOK {
			t.Errorf("exit %d\n%s", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not exit after cancellation")
	}
	logs := errb.String()
	for _, want := range []string{`"service":"faithful-directory"`, `"node":"n1"`, "server.start", "server.stop", "server.config.load", "INSECURE DEVELOPMENT MODE"} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs lack %q:\n%s", want, logs)
		}
	}
}

func TestServeFailsWhenPortBusy(t *testing.T) {
	t.Parallel()
	ln, err := listenLocal(t)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	path := writeConfig(t, `{"server":{"dev_mode":true,"listen":"`+ln.Addr().String()+`"},"audit":{"allow_non_durable":true}}`)
	code, _, stderr := runArgs(t, nil, "--config", path)
	if code != exitRuntime || !strings.Contains(stderr, "server failed") {
		t.Errorf("code %d stderr %q", code, stderr)
	}
}

func TestServeFailsOnUnloadableCertificate(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	cert, key := writeCert(t, dir, 0o600)
	path := writeConfig(t, `{"tls":{"cert_file":`+quoteJSON(cert)+`,"key_file":`+quoteJSON(key)+`},"audit":{"allow_non_durable":true}}`)
	if err := os.WriteFile(cert, []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runArgs(t, nil, "--config", path)
	if code != exitRuntime || !strings.Contains(stderr, "cannot create server") {
		t.Errorf("code %d stderr %q", code, stderr)
	}
}

func TestEnvLookup(t *testing.T) {
	t.Parallel()
	env := []string{"A=1", "FD_CONFIG=/x=y", "noequals"}
	if envLookup(env, "FD_CONFIG") != "/x=y" || envLookup(env, "B") != "" {
		t.Error("envLookup")
	}
}

func TestExampleConfigsValidate(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	cert, key := writeCert(t, dir, 0o600)
	// The production example validates once its TLS files exist.
	env := []string{"FD_TLS_CERT_FILE=" + cert, "FD_TLS_KEY_FILE=" + key}
	// Until the ledger is wired in (Phase 1) the production example is refused
	// for its non-durable audit sink, exactly as start-up refuses it.
	if code, _, stderr := runArgs(t, env, "--config", "../../configs/example.json", "--check-config"); code != exitConfigInvalid || !strings.Contains(stderr, "audit sink is not durable") {
		t.Errorf("example.json: %d %s", code, stderr)
	}
	if code, _, stderr := runArgs(t, append(env, "FD_AUDIT_ALLOW_NON_DURABLE=true"), "--config", "../../configs/example.json", "--check-config"); code != exitOK {
		t.Errorf("example.json with the audit override: %d %s", code, stderr)
	}
	if code, _, stderr := runArgs(t, nil, "--config", "../../configs/dev.json", "--check-config"); code != exitOK || !strings.Contains(stderr, "INSECURE") {
		t.Errorf("dev.json: %d %s", code, stderr)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

func TestCheckConfigStdoutFailure(t *testing.T) {
	t.Parallel()
	path := writeConfig(t, `{"server":{"dev_mode":true},"audit":{"allow_non_durable":true}}`)
	var errb bytes.Buffer
	code := run(t.Context(), []string{"--config", path, "--check-config"}, nil, failWriter{}, &errb)
	if code != exitRuntime || !strings.Contains(errb.String(), "cannot print configuration") {
		t.Errorf("code %d stderr %q", code, errb.String())
	}
}

func TestServeFallsBackToInfoOnUnknownLevel(t *testing.T) {
	t.Parallel()
	ln, err := listenLocal(t)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	cfg := config.Defaults()
	cfg.NodeID, cfg.Server.DevMode, cfg.Server.Listen, cfg.Logging.Level = "n", true, ln.Addr().String(), "bogus"
	cfg.Audit.AllowNonDurable = true
	var errb bytes.Buffer
	if code := serve(t.Context(), &cfg, &errb); code != exitRuntime {
		t.Errorf("code %d", code)
	}
	if !strings.Contains(errb.String(), `"level":"INFO"`) {
		t.Errorf("expected info-level logging: %s", errb.String())
	}
}

// listenLocal opens a TCP listener on a free loopback port, bound to the test
// context.
func listenLocal(t *testing.T) (net.Listener, error) {
	t.Helper()
	var lc net.ListenConfig
	return lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
}

// FD-PR1-G1-01: the binary only has the log-only sink, which is not durable.
func TestRunRefusesLogAuditWithoutOverride(t *testing.T) {
	t.Parallel()
	path := writeConfig(t, `{"server":{"dev_mode":true}}`)
	code, _, stderr := runArgs(t, nil, "--config", path)
	if code != exitRuntime || !strings.Contains(stderr, "audit sink is not durable") {
		t.Errorf("code %d stderr %q", code, stderr)
	}
}

func TestRunStartsWithDevFlagAndWarns(t *testing.T) {
	t.Parallel()
	ln, err := listenLocal(t)
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if cerr := ln.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	path := writeConfig(t, `{"server":{"dev_mode":true,"listen":"`+addr+`"}}`)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var out bytes.Buffer
	errb := &lockedBuffer{}
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"--config", path, "--dev-allow-log-audit"}, nil, &out, errb)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(errb.String(), "server listening") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if code := <-done; code != exitOK {
		t.Fatalf("code %d stderr %s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "AUDIT IS NOT DURABLE") {
		t.Errorf("no non-durable warning: %s", errb.String())
	}
}

func TestCheckConfigReportsAuditDurability(t *testing.T) {
	t.Parallel()
	path := writeConfig(t, `{"server":{"dev_mode":true}}`)
	// Without the override --check-config exits 3, exactly when start-up
	// refuses to run, and prints no configuration.
	code, out, stderr := runArgs(t, nil, "--config", path, "--check-config")
	if code != exitConfigInvalid || out != "" || !strings.Contains(stderr, "audit sink is not durable") {
		t.Errorf("default: code %d out %q stderr %q", code, out, stderr)
	}
	// ...and the start-up path agrees.
	if code, _, stderr := runArgs(t, nil, "--config", path); code != exitRuntime || !strings.Contains(stderr, "audit sink is not durable") {
		t.Errorf("start-up: code %d stderr %q", code, stderr)
	}
	for name, args := range map[string][]string{
		"flag":   {"--config", path, "--check-config", "--dev-allow-log-audit"},
		"config": {"--config", writeConfig(t, `{"server":{"dev_mode":true},"audit":{"allow_non_durable":true}}`), "--check-config"},
	} {
		code, out, stderr := runArgs(t, nil, args...)
		if code != exitOK || !strings.Contains(out, `"allow_non_durable": true`) || !strings.Contains(stderr, "AUDIT IS NOT DURABLE") {
			t.Errorf("%s: code %d out %q stderr %q", name, code, out, stderr)
		}
	}
	env := []string{"FD_AUDIT_ALLOW_NON_DURABLE=true"}
	if code, out, _ := runArgs(t, env, "--config", path, "--check-config"); code != exitOK || !strings.Contains(out, `"allow_non_durable": true`) {
		t.Errorf("env: code %d %q", code, out)
	}
}

// FD-PR1-R6-03: the startup notice must not depend on the log threshold.
func TestNonDurableNoticeSurvivesErrorLogLevel(t *testing.T) {
	t.Parallel()
	ln, err := listenLocal(t)
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if cerr := ln.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	path := writeConfig(t, `{"server":{"dev_mode":true,"listen":"`+addr+`"},"logging":{"level":"error"}}`)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var out bytes.Buffer
	errb := &lockedBuffer{}
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"--config", path, "--dev-allow-log-audit"}, nil, &out, errb)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/readyz", http.NoBody)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if resp, derr := http.DefaultClient.Do(req); derr == nil {
			_ = resp.Body.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if code := <-done; code != exitOK {
		t.Fatalf("code %d stderr %s", code, errb.String())
	}
	got := errb.String()
	if !strings.Contains(got, "WARNING: AUDIT IS NOT DURABLE") {
		t.Errorf("notice missing at error level: %s", got)
	}
	if strings.Contains(got, `"level":"WARN"`) {
		t.Errorf("logger warning leaked past the error threshold: %s", got)
	}
}

// The exit codes are the portfolio table (knowledge/14-open-source-standard.md):
// 0 ok, 1 findings, 2 usage, 3 input error, 4 internal error. A server has no
// findings, so it never exits 1.
func TestExitCodesFollowThePortfolioTable(t *testing.T) {
	t.Parallel()
	if exitOK != 0 || exitUsage != 2 || exitConfigUnreadable != 3 || exitConfigInvalid != 3 || exitRuntime != 4 {
		t.Errorf("exit codes: ok=%d usage=%d unreadable=%d invalid=%d runtime=%d",
			exitOK, exitUsage, exitConfigUnreadable, exitConfigInvalid, exitRuntime)
	}
	_, _, stderr := runArgs(t, nil, "-h")
	for _, want := range []string{"0 ok", "2 usage", "3 configuration", "4 internal"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("usage text lacks %q: %s", want, stderr)
		}
	}
}
