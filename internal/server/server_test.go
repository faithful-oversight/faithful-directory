// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faithful-oversight/faithful-directory/internal/config"
	"github.com/faithful-oversight/faithful-directory/internal/logging"
	"github.com/faithful-oversight/faithful-directory/internal/version"
)

func TestNewRequiresConfig(t *testing.T) {
	t.Parallel()
	if _, err := New(Options{}); err == nil {
		t.Error("nil config accepted")
	}
}

func TestNewFailsOnBadCertificate(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.TLS.CertFile, cfg.TLS.KeyFile = "/nonexistent/cert", "/nonexistent/key"
	if _, err := New(Options{Config: cfg, Audit: &recSink{}}); err == nil || !strings.Contains(err.Error(), "tls") {
		t.Errorf("err = %v", err)
	}
}

func TestNewDefaults(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Audit.AllowNonDurable = true // no sink given: the discarding default
	s, err := New(Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if w := serve(s.Handler(), "GET", "/healthz", nil, nil); w.Code != 200 {
		t.Errorf("code %d", w.Code)
	}
}

func TestHealthz(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	for _, m := range []string{"GET", "HEAD"} {
		w := serve(f.srv.Handler(), m, "/healthz", nil, nil)
		if w.Code != 200 {
			t.Errorf("%s code %d", m, w.Code)
		}
	}
	w := serve(f.srv.Handler(), "GET", "/healthz", nil, nil)
	if m := decodeJSON(t, w); len(m) != 1 || m["status"] != "ok" {
		t.Errorf("healthz must reveal nothing but status: %v", m)
	}
	if w := serve(f.srv.Handler(), "POST", "/healthz", nil, nil); w.Code != 405 {
		t.Errorf("POST code %d", w.Code)
	}
}

func TestRoutesCarryEverySecurityHeader(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	for _, p := range []string{"/healthz", "/readyz", "/version", "/api/v1/", "/nope"} {
		w := serve(f.srv.Handler(), "GET", p, nil, nil)
		for _, h := range []string{
			"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
			"Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy", "Cache-Control", "X-Request-ID", "X-Correlation-ID",
		} {
			if w.Header().Get(h) == "" {
				t.Errorf("%s lacks %s", p, h)
			}
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s Cache-Control = %q", p, w.Header().Get("Cache-Control"))
		}
	}
}

func TestVersionEndpoint(t *testing.T) {
	oldV, oldC, oldD := version.Version, version.Commit, version.Date
	t.Cleanup(func() { version.Version, version.Commit, version.Date = oldV, oldC, oldD })
	version.Version, version.Commit, version.Date = "v9.9.9", "deadbeef", "2026-11-22T00:00:00Z"
	f := newFixture(t, nil)
	m := decodeJSON(t, serve(f.srv.Handler(), "GET", "/version", nil, nil))
	if m["version"] != "v9.9.9" || m["commit"] != "deadbeef" || m["date"] != "2026-11-22T00:00:00Z" || !strings.HasPrefix(fmt.Sprint(m["go"]), "go") {
		t.Errorf("version = %v", m)
	}
	if w := serve(f.srv.Handler(), "DELETE", "/version", nil, nil); w.Code != 405 {
		t.Errorf("DELETE code %d", w.Code)
	}
}

func TestReadyz(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	h := f.srv.Handler()
	if w := serve(h, "GET", "/readyz", nil, nil); w.Code != 200 || decodeJSON(t, w)["status"] != "ready" {
		t.Errorf("no checks should be ready: %d %s", w.Code, w.Body)
	}
	if w := serve(h, "POST", "/readyz", nil, nil); w.Code != 405 {
		t.Errorf("POST code %d", w.Code)
	}
}

func TestReadyzChecks(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *config.Config) { c.Server.ReadinessTimeout = config.Duration(100 * time.Millisecond) })
	h := f.srv.Handler()

	f.srv.AddReadinessCheck("db", func(context.Context) error { return nil })
	if w := serve(h, "GET", "/readyz", nil, nil); w.Code != 200 {
		t.Fatalf("healthy: %d", w.Code)
	}

	f.clock.Advance(2 * time.Second)
	f.srv.AddReadinessCheck("ldap-bind", func(context.Context) error { return errors.New("bind refused for svc password=hunter2secret") })
	w := serve(h, "GET", "/readyz", nil, nil)
	if w.Code != 503 {
		t.Fatalf("failing check: %d", w.Code)
	}
	body := w.Body.String()
	if m := decodeJSON(t, w); len(m) != 1 || m["status"] != "not_ready" {
		t.Errorf("body = %v", m)
	}
	if strings.Contains(body, "ldap-bind") || strings.Contains(body, "refused") {
		t.Errorf("details leaked to unauthenticated caller: %s", body)
	}
	if !strings.Contains(f.logs.String(), "ldap-bind") || strings.Contains(f.logs.String(), "hunter2secret") {
		t.Errorf("failure details missing or unredacted in log: %s", f.logs.String())
	}
}

func TestReadyzTimeoutPanicAndCache(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *config.Config) { c.Server.ReadinessTimeout = config.Duration(100 * time.Millisecond) })
	h := f.srv.Handler()

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	f.srv.AddReadinessCheck("hung", func(context.Context) error { <-release; return nil })
	start := time.Now()
	if w := serve(h, "GET", "/readyz", nil, nil); w.Code != 503 {
		t.Errorf("hung check: %d", w.Code)
	}
	if time.Since(start) > 2*time.Second {
		t.Error("readiness did not honor its timeout")
	}
	if !strings.Contains(f.logs.String(), "timed out") {
		t.Errorf("no timeout log: %s", f.logs.String())
	}

	f2 := newFixture(t, nil)
	f2.srv.AddReadinessCheck("panics", func(context.Context) error { panic("boom") })
	if w := serve(f2.srv.Handler(), "GET", "/readyz", nil, nil); w.Code != 503 {
		t.Errorf("panicking check: %d", w.Code)
	}

	// Results are cached for readinessCacheTTL so callers cannot hammer dependencies.
	f3 := newFixture(t, nil)
	var calls int
	var mu sync.Mutex
	f3.srv.AddReadinessCheck("count", func(context.Context) error { mu.Lock(); calls++; mu.Unlock(); return nil })
	for range 5 {
		serve(f3.srv.Handler(), "GET", "/readyz", nil, nil)
	}
	if calls != 1 {
		t.Errorf("checks ran %d times within the cache window, want 1", calls)
	}
	f3.clock.Advance(2 * readinessCacheTTL)
	serve(f3.srv.Handler(), "GET", "/readyz", nil, nil)
	if calls != 2 {
		t.Errorf("checks ran %d times after expiry, want 2", calls)
	}
}

func TestReadyzDraining(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	f.srv.draining.Store(true)
	if w := serve(f.srv.Handler(), "GET", "/readyz", nil, nil); w.Code != 503 {
		t.Errorf("draining server must not be ready: %d", w.Code)
	}
}

func TestAPIPlaceholderRequiresAuth(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	for _, p := range []string{"/api/v1", "/api/v1/", "/api/v1/users", "/api/v1/users/42/groups"} {
		for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
			w := serve(f.srv.Handler(), m, p, nil, nil)
			if w.Code != http.StatusUnauthorized {
				t.Errorf("%s %s: %d, want 401", m, p, w.Code)
			}
			if w.Header().Get("WWW-Authenticate") == "" {
				t.Errorf("%s %s lacks WWW-Authenticate", m, p)
			}
		}
	}
	f.clock.Advance(time.Minute) // the 25 requests above exhausted the burst
	w := serve(f.srv.Handler(), "GET", "/api/v1/users", map[string]string{"Authorization": "Bearer anything"}, nil)
	if w.Code != 401 {
		t.Errorf("a presented token must not grant access yet: %d", w.Code)
	}
	if w := serve(f.srv.Handler(), "OPTIONS", "/api/v1/users", nil, nil); w.Code != 405 {
		t.Errorf("OPTIONS: %d", w.Code)
	}
	ev := f.sink.byAction(ActionAuthFailure)
	if len(ev) == 0 || ev[0].Status != StatusDenied || ev[0].StatusCode != "unauthenticated" || ev[0].SrcIP != "192.0.2.10" || ev[0].Path != "/api/v1" {
		t.Errorf("audit = %+v", ev)
	}
	if strings.Contains(f.logs.String(), "Bearer anything") {
		t.Error("credential logged")
	}
}

func TestAPIRateLimitedButHealthIsNot(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *config.Config) { c.RateLimit.Burst = 3; c.RateLimit.RequestsPerSecond = 1 })
	h := f.srv.Handler()
	codes := make([]int, 0, 5)
	for range 5 {
		codes = append(codes, serve(h, "GET", "/api/v1/x", nil, nil).Code)
	}
	if fmt.Sprint(codes) != "[401 401 401 429 429]" {
		t.Errorf("codes = %v", codes)
	}
	for i := range 20 {
		if w := serve(h, "GET", "/healthz", nil, nil); w.Code != 200 {
			t.Fatalf("health probe throttled at %d", i)
		}
	}
	if ev := f.sink.byAction(ActionRequestRejected); len(ev) == 0 || ev[0].StatusCode != "rate_limited" {
		t.Errorf("audit = %+v", ev)
	}
}

func TestRateLimitDisabled(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *config.Config) { c.RateLimit.Enabled = false })
	for i := range 100 {
		if w := serve(f.srv.Handler(), "GET", "/api/v1/x", nil, nil); w.Code != 401 {
			t.Fatalf("request %d: %d", i, w.Code)
		}
	}
}

func TestNotFoundIsJSON(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	w := serve(f.srv.Handler(), "GET", "/does/not/exist", nil, nil)
	if w.Code != 404 || w.Header().Get("Content-Type") != "application/json" || decodeJSON(t, w)["error"] != "not_found" {
		t.Errorf("code %d type %q body %s", w.Code, w.Header().Get("Content-Type"), w.Body)
	}
}

func TestOversizedBodyRejectedAtServer(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *config.Config) { c.Server.MaxBodyBytes = 16 })
	w := serve(f.srv.Handler(), "POST", "/api/v1/x", nil, strings.NewReader(strings.Repeat("a", 64)))
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("code %d", w.Code)
	}
}

func TestCorrelationHeaderEndToEnd(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	w := serve(f.srv.Handler(), "GET", "/healthz", map[string]string{"X-Correlation-ID": "FD-77"}, nil)
	if w.Header().Get("X-Correlation-ID") != "FD-77" || !strings.Contains(f.logs.String(), `"correlation_id":"FD-77"`) {
		t.Errorf("header %q logs %s", w.Header().Get("X-Correlation-ID"), f.logs.String())
	}
	r := serve(f.srv.Handler(), "GET", "/api/v1/", map[string]string{"X-Correlation-ID": "FD-88"}, nil)
	if ev := f.sink.byAction(ActionAuthFailure); len(ev) == 0 || ev[0].CorrelationID != "FD-88" || ev[0].RequestID != r.Header().Get("X-Request-ID") {
		t.Errorf("audit lacks correlation: %+v", ev)
	}
}

// --- lifecycle -------------------------------------------------------------

func startServer(t *testing.T, s *Server) (addr string, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	ln, err := listenLocal(t)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	ch := make(chan error, 1)
	go func() { ch <- s.Serve(ctx, ln) }()
	t.Cleanup(cancel)
	return ln.Addr().String(), cancel, ch
}

func waitDone(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("server did not stop")
		return nil
	}
}

func TestServeAndGracefulShutdown(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	addr, cancel, done := startServer(t, f.srv)

	resp, err := get(t, http.DefaultClient, "http://"+addr+"/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status %d", resp.StatusCode)
	}

	cancel()
	if err := waitDone(t, done); err != nil {
		t.Fatalf("clean shutdown returned %v", err)
	}
	mustFailGet(t, http.DefaultClient, "http://"+addr+"/healthz", "server still accepting after shutdown")

	start := f.sink.byAction(ActionStart)
	cfgLoad := f.sink.byAction(ActionConfigLoad)
	stop := f.sink.byAction(ActionStop)
	if len(start) != 1 || len(cfgLoad) != 1 || len(stop) != 1 {
		t.Fatalf("events: start=%d load=%d stop=%d", len(start), len(cfgLoad), len(stop))
	}
	if cfgLoad[0].Attrs["config_sha256"] != "digest" || start[0].Attrs["listen"] != addr || start[0].Attrs["tls"] != "false" {
		t.Errorf("attrs: %+v %+v", cfgLoad[0].Attrs, start[0].Attrs)
	}
	if stop[0].Status != StatusSuccess {
		t.Errorf("stop = %+v", stop[0])
	}
	if !strings.Contains(f.logs.String(), "INSECURE DEVELOPMENT MODE") {
		t.Errorf("dev mode warning not logged: %s", f.logs.String())
	}
	if !strings.Contains(f.logs.String(), "shutdown complete") {
		t.Errorf("no shutdown log: %s", f.logs.String())
	}
}

func TestShutdownWaitsForInFlightRequests(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	started, release := make(chan struct{}), make(chan struct{})
	inner := f.srv.handler
	f.srv.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(started)
			<-release
			fmt.Fprint(w, "finished")
			return
		}
		inner.ServeHTTP(w, r)
	})
	addr, cancel, done := startServer(t, f.srv)

	type result struct {
		body string
		err  error
	}
	res := make(chan result, 1)
	go func() {
		resp, err := get(t, http.DefaultClient, "http://"+addr+"/slow")
		if err != nil {
			res <- result{err: err}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		res <- result{string(b), err}
	}()
	<-started
	cancel()
	select {
	case err := <-done:
		t.Fatalf("shutdown finished while a request was in flight: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if r := <-res; r.err != nil || r.body != "finished" {
		t.Errorf("in-flight request: %+v", r)
	}
	if err := waitDone(t, done); err != nil {
		t.Errorf("shutdown: %v", err)
	}
}

func TestShutdownTimeoutForcesClose(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *config.Config) { c.Server.ShutdownTimeout = config.Duration(time.Second) })
	started := make(chan struct{})
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	f.srv.handler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(started)
		<-block
	})
	addr, cancel, done := startServer(t, f.srv)
	go func() {
		resp, err := get(t, http.DefaultClient, "http://"+addr+"/")
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-started
	cancel()
	err := waitDone(t, done)
	if !errors.Is(err, ErrShutdownTimeout) {
		t.Fatalf("err = %v, want ErrShutdownTimeout", err)
	}
	if ev := f.sink.byAction(ActionStop); len(ev) != 1 || ev[0].Status != StatusFailure || ev[0].StatusCode != "shutdown_timeout" {
		t.Errorf("stop audit = %+v", ev)
	}
}

func TestServeFailsClosedWhenAuditFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	f.sink.err = errors.New("ledger unavailable")
	ln, err := listenLocal(t)
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	err = f.srv.Serve(t.Context(), ln)
	if err == nil || !strings.Contains(err.Error(), "refusing to start") {
		t.Fatalf("err = %v", err)
	}
	dialer := net.Dialer{Timeout: 200 * time.Millisecond}
	if c, derr := dialer.DialContext(t.Context(), "tcp", addr); derr == nil {
		_ = c.Close()
		t.Error("listener left open after refusing to start")
	}
}

func TestServeReportsListenerFailure(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	ln, err := listenLocal(t)
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close() // Serve will fail immediately
	if err := f.srv.Serve(t.Context(), ln); err == nil {
		t.Fatal("expected error")
	}
	if ev := f.sink.byAction(ActionStop); len(ev) != 1 || ev[0].Status != StatusFailure || ev[0].StatusCode != "serve_failed" {
		t.Errorf("stop audit = %+v", ev)
	}
}

func TestRunListenError(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *config.Config) { c.Server.Listen = "256.0.0.1:1" })
	if err := f.srv.Run(t.Context()); err == nil || !strings.Contains(err.Error(), "listen") {
		t.Errorf("err = %v", err)
	}
}

func TestRunServes(t *testing.T) {
	t.Parallel()
	probe, err := listenLocal(t)
	if err != nil {
		t.Fatal(err)
	}
	listen := probe.Addr().String()
	_ = probe.Close()
	f := newFixture(t, func(c *config.Config) { c.Server.Listen = listen })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- f.srv.Run(ctx) }()
	var resp *http.Response
	for range 100 {
		if resp, err = get(t, http.DefaultClient, "http://"+listen+"/healthz"); err == nil {
			_ = resp.Body.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := waitDone(t, done); err != nil {
		t.Errorf("Run: %v", err)
	}
}

// --- TLS end to end ----------------------------------------------------------

// get performs a GET bound to the test context.
func get(t *testing.T, c *http.Client, url string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	return c.Do(req)
}

// mustFailGet asserts the GET fails (for example a refused handshake).
func mustFailGet(t *testing.T, c *http.Client, url, msg string) {
	t.Helper()
	resp, err := get(t, c, url)
	if err == nil {
		_ = resp.Body.Close()
		t.Error(msg)
	}
}

func tlsClient(pool *x509.CertPool, mutate func(*tls.Config)) *http.Client {
	cfg := &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}
	if mutate != nil {
		mutate(cfg)
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}, Timeout: 5 * time.Second}
}

func TestServeTLSWithHotReload(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	certPath, keyPath, certPEM := writeCertPair(t, dir, 1, time.Now().Add(90*24*time.Hour))
	f := newFixture(t, func(c *config.Config) {
		c.Server.DevMode = false
		c.TLS.CertFile, c.TLS.KeyFile = certPath, keyPath
		c.TLS.ReloadInterval = config.Duration(time.Second)
	})
	addr, cancel, done := startServer(t, f.srv)

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	url := "https://localhost:" + port + "/healthz"

	client := tlsClient(pool, nil)
	resp, err := get(t, client, url)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 {
		t.Fatalf("TLS state %+v", resp.TLS)
	}
	if resp.TLS.Version != tls.VersionTLS13 {
		t.Errorf("TLS 1.3 should be preferred, got %x", resp.TLS.Version)
	}
	if resp.ProtoMajor != 2 {
		t.Errorf("expected HTTP/2, got %s", resp.Proto)
	}
	if got := resp.Header.Get("Strict-Transport-Security"); !strings.Contains(got, "max-age") {
		t.Errorf("HSTS missing over TLS: %q", got)
	}
	if resp.TLS.PeerCertificates[0].SerialNumber.Int64() != 1 {
		t.Error("wrong initial certificate")
	}

	// Legacy protocol versions are refused.
	old := tlsClient(pool, func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS10, tls.VersionTLS11 })
	mustFailGet(t, old, url, "TLS 1.1 handshake succeeded")
	// A weak TLS 1.2 suite is refused.
	weak := tlsClient(pool, func(c *tls.Config) {
		c.MaxVersion = tls.VersionTLS12
		c.CipherSuites = []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}
	})
	mustFailGet(t, weak, url, "RSA/CBC handshake succeeded")
	// Modern TLS 1.2 still works.
	t12 := tlsClient(pool, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })
	r12, err := get(t, t12, url)
	if err != nil {
		t.Fatalf("TLS 1.2 client: %v", err)
	}
	_ = r12.Body.Close()

	// Renewal: new files appear, no restart.
	_, _, newPEM := writeCertPair(t, dir, 2, time.Now().Add(90*24*time.Hour))
	pool.AppendCertsFromPEM(newPEM)
	f.clock.Advance(5 * time.Second)
	fresh := tlsClient(pool, nil)
	resp, err = get(t, fresh, url)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := resp.TLS.PeerCertificates[0].SerialNumber.Int64(); got != 2 {
		t.Errorf("certificate not hot reloaded; serial %d", got)
	}

	cancel()
	if err := waitDone(t, done); err != nil {
		t.Errorf("shutdown: %v", err)
	}
	if ev := f.sink.byAction(ActionStart); len(ev) != 1 || ev[0].Attrs["tls"] != "true" {
		t.Errorf("start audit = %+v", ev)
	}
	if ev := f.sink.byAction(ActionTLSReload); len(ev) != 1 || ev[0].Attrs["serial"] != "2" {
		t.Errorf("reload audit = %+v", ev)
	}
}

func TestPlainHTTPClientRefusedOnTLSListener(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	certPath, keyPath, _ := writeCertPair(t, dir, 1, time.Now().Add(time.Hour))
	f := newFixture(t, func(c *config.Config) {
		c.Server.DevMode = false
		c.TLS.CertFile, c.TLS.KeyFile = certPath, keyPath
	})
	addr, _, _ := startServer(t, f.srv)
	resp, err := get(t, http.DefaultClient, "http://"+addr+"/healthz")
	if err == nil {
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode == http.StatusOK {
			t.Error("plain HTTP served on a TLS listener")
		}
	}
}

// TestReviewVersionMinimalOutsideDevMode covers review finding 19 (/version).
func TestReviewVersionMinimalOutsideDevMode(t *testing.T) {
	oldV, oldC, oldD := version.Version, version.Commit, version.Date
	t.Cleanup(func() { version.Version, version.Commit, version.Date = oldV, oldC, oldD })
	version.Version, version.Commit, version.Date = "v1.0.0", "deadbeefcafe", "2026-01-01T00:00:00Z"

	f := newFixture(t, func(c *config.Config) { c.Server.DevMode = false; c.Server.Listen = "127.0.0.1:8443" })
	// Outside dev mode the loopback names are not accepted; use the listen host.
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/version", http.NoBody)
	r.Host = "127.0.0.1:8443"
	w := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(w, r)
	m := decodeJSON(t, w)
	if len(m) != 1 || m["version"] != "v1.0.0" {
		t.Errorf("production /version = %v, want only the version", m)
	}
	for _, leak := range []string{"deadbeef", "2026-01-01", "go1"} {
		if strings.Contains(w.Body.String(), leak) {
			t.Errorf("/version leaks %q", leak)
		}
	}
}

// TestReviewHostAllowList covers review finding 19 (DNS rebinding).
func TestReviewHostAllowList(t *testing.T) {
	t.Parallel()
	prod := func(c *config.Config) {
		c.Server.DevMode = false
		c.Server.Listen = "10.1.2.3:8443"
		c.Server.AllowedHosts = []string{"fd.example.com", "FD-Alt.example.com."}
	}
	hostCases := []struct {
		name, host string
		mutate     func(*config.Config)
		path       string
		want       int
	}{
		{"configured name", "fd.example.com", prod, "/api/v1/x", 401},
		{"configured name with port", "fd.example.com:8443", prod, "/api/v1/x", 401},
		{"case and trailing dot", "FD.Example.COM.", prod, "/api/v1/x", 401},
		{"second name normalised", "fd-alt.example.com", prod, "/api/v1/x", 401},
		{"rebinding host", "evil.example.net", prod, "/api/v1/x", 421},
		{"rebinding host with port", "evil.example.net:8443", prod, "/api/v1/x", 421},
		{"listen IP not auto-allowed when names set", "10.1.2.3", prod, "/api/v1/x", 421},
		{"suffix trick", "fd.example.com.evil.net", prod, "/api/v1/x", 421},
		{"prefix trick", "evilfd.example.com", prod, "/api/v1/x", 421},
		{"empty host", "", prod, "/api/v1/x", 421},
		{"userinfo trick", "fd.example.com@evil.net", prod, "/api/v1/x", 421},
		{"rejected on version too", "evil.example.net", prod, "/version", 421},
		{"rejected on 404 path", "evil.example.net", prod, "/nope", 421},
		{"health probe by pod IP exempt", "10.9.9.9", prod, "/healthz", 200},
		{"readyz exempt", "10.9.9.9", prod, "/readyz", 200},
		{"default: listen host", "10.1.2.3:8443", func(c *config.Config) { c.Server.DevMode = false; c.Server.Listen = "10.1.2.3:8443" }, "/api/v1/x", 401},
		{"default: localhost denied outside dev", "localhost", func(c *config.Config) { c.Server.DevMode = false; c.Server.Listen = "10.1.2.3:8443" }, "/api/v1/x", 421},
		{"dev: localhost", "localhost:8080", nil, "/api/v1/x", 401},
		{"dev: 127.0.0.1", "127.0.0.1:8080", nil, "/api/v1/x", 401},
		{"dev: ipv6 loopback", "[::1]:8080", nil, "/api/v1/x", 401},
		{"dev: foreign name", "attacker.example", nil, "/api/v1/x", 421},
		{"dev: foreign ip", "192.0.2.50", nil, "/api/v1/x", 421},
	}
	for _, tc := range hostCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, tc.mutate)
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.path, http.NoBody)
			r.Host = tc.host
			r.RemoteAddr = "192.0.2.10:1"
			w := httptest.NewRecorder()
			f.srv.Handler().ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("host %q: code %d, want %d (%s)", tc.host, w.Code, tc.want, w.Body)
			}
			if tc.want == 421 {
				if decodeJSON(t, w)["error"] != "host_not_allowed" {
					t.Errorf("body %s", w.Body)
				}
				if ev := f.sink.byAction(ActionRequestRejected); len(ev) != 1 || ev[0].StatusCode != "host_not_allowed" {
					t.Errorf("audit = %+v", ev)
				}
			}
		})
	}
}

func TestRequestHost(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"a.com": "a.com", "A.com:80": "a.com", "[::1]:80": "::1", "[::1]": "::1", "a.com.": "a.com", "": "",
	} {
		if got := requestHost(in); got != want {
			t.Errorf("requestHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// OPTIONS * must reach the middleware (Host check, security headers, access
// log) instead of being answered by net/http before it.
func TestRound2OptionsStarGoesThroughMiddleware(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	if !f.srv.httpServer().DisableGeneralOptionsHandler {
		t.Fatal("DisableGeneralOptionsHandler is not set")
	}
	ln, err := listenLocal(t)
	if err != nil {
		t.Fatal(err)
	}
	hs := f.srv.httpServer()
	go func() { _ = hs.Serve(ln) }()
	t.Cleanup(func() { _ = hs.Close() })

	send := func(host string) (int, http.Header) {
		t.Helper()
		conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := fmt.Fprintf(conn, "OPTIONS * HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodOptions, "*", http.NoBody)
		resp, err := http.ReadResponse(bufio.NewReader(conn), req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Header
	}
	// Allowed host: the middleware answers, so the hardening headers are there.
	status, hdr := send("localhost")
	if hdr.Get("X-Content-Type-Options") != "nosniff" || hdr.Get("X-Request-ID") == "" {
		t.Errorf("OPTIONS * bypassed the middleware; headers: %v", hdr)
	}
	if status == http.StatusOK && hdr.Get("Allow") != "" {
		t.Errorf("net/http's default OPTIONS answer leaked: %d %v", status, hdr)
	}
	// Foreign host: the allow-list rejects it.
	if status, _ := send("attacker.example"); status != http.StatusMisdirectedRequest {
		t.Errorf("OPTIONS * with a foreign Host = %d, want 421", status)
	}
}

// durableSink is a test stand-in for the ledger.
type durableSink struct{ NopAuditSink }

func (durableSink) Durable() bool { return true }

func TestNonDurableSinksRefusedWithoutOverride(t *testing.T) {
	t.Parallel()
	lg := logging.New(logging.Options{Writer: io.Discard})
	sinks := map[string]AuditSink{
		"log":     LogAuditSink{Logger: lg},
		"nop":     NopAuditSink{},
		"nil":     nil,
		"claimed": nonDurableClaim{},
	}
	for name, sink := range sinks {
		_, err := New(Options{Config: testConfig(), Audit: sink})
		if !errors.Is(err, ErrNonDurableAudit) {
			t.Errorf("%s: err = %v, want ErrNonDurableAudit", name, err)
		}
	}
}

// nonDurableClaim implements DurableAuditSink but answers false.
type nonDurableClaim struct{ NopAuditSink }

func (nonDurableClaim) Durable() bool { return false }

func TestLogAuditSinkAcceptedWithOverrideAndWarns(t *testing.T) {
	t.Parallel()
	logs := &syncBuffer{}
	lg := logging.New(logging.Options{Writer: logs})
	cfg := testConfig()
	cfg.Audit.AllowNonDurable = true
	srv, err := New(Options{Config: cfg, Logger: lg, Audit: LogAuditSink{Logger: lg}})
	if err != nil {
		t.Fatal(err)
	}
	if IsDurable(LogAuditSink{}) {
		t.Error("LogAuditSink claims durability")
	}
	w := serve(srv.Handler(), "GET", "/readyz", nil, nil)
	if w.Code != 200 || decodeJSON(t, w)["audit"] != "non_durable" {
		t.Errorf("readyz = %d %s", w.Code, w.Body)
	}
	ln, err := listenLocal(t)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(logs.String(), "server listening") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "AUDIT IS NOT DURABLE") {
		t.Errorf("startup warning missing: %s", logs.String())
	}
}

func TestDurableSinkStartsNormally(t *testing.T) {
	t.Parallel()
	logs := &syncBuffer{}
	srv, err := New(Options{Config: testConfig(), Logger: logging.New(logging.Options{Writer: logs}), Audit: durableSink{}})
	if err != nil {
		t.Fatal(err)
	}
	w := serve(srv.Handler(), "GET", "/readyz", nil, nil)
	if _, has := decodeJSON(t, w)["audit"]; has || w.Code != 200 {
		t.Errorf("durable sink readyz = %d %s", w.Code, w.Body)
	}
	ln, err := listenLocal(t)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(logs.String(), "server listening") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), "NOT DURABLE") {
		t.Errorf("unexpected warning: %s", logs.String())
	}
}
