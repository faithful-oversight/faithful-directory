// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/faithful-oversight/faithful-directory/internal/config"
	"github.com/faithful-oversight/faithful-directory/internal/logging"
	"github.com/faithful-oversight/faithful-directory/internal/version"
)

// readinessCacheTTL bounds how often unauthenticated /readyz calls can
// trigger the registered checks (which may hit databases or directories).
const readinessCacheTTL = time.Second

// ReadinessCheck reports whether a dependency is usable. It must honor ctx.
type ReadinessCheck func(ctx context.Context) error

// Options are the dependencies of New. Only Config is required.
type Options struct {
	Config *config.Config
	Logger *slog.Logger
	Audit  AuditSink
	Clock  func() time.Time
	// Rand supplies entropy for request IDs (crypto/rand by default).
	Rand io.Reader
}

// Server is the Faithful Directory HTTP server.
type Server struct {
	cfg      *config.Config
	log      *slog.Logger
	audit    AuditSink
	clock    func() time.Time
	rej      *rejector
	limiter  *Limiter
	reloader *CertReloader
	handler  http.Handler

	draining atomic.Bool

	checksMu sync.RWMutex
	checks   []namedCheck

	readyMu     sync.Mutex
	readyAt     time.Time
	readyResult bool
}

type namedCheck struct {
	name string
	fn   ReadinessCheck
}

// New builds a Server. It loads the TLS certificate when TLS is configured,
// so a bad certificate fails here rather than at the first handshake.
func New(o Options) (*Server, error) {
	if o.Config == nil {
		return nil, errors.New("server: config is required")
	}
	cfg := o.Config
	s := &Server{cfg: cfg, log: o.Logger, audit: o.Audit, clock: o.Clock}
	if s.clock == nil {
		s.clock = defaultClock
	}
	if s.log == nil {
		s.log = logging.New(logging.Options{})
	}
	if s.audit == nil {
		s.audit = NopAuditSink{}
	}
	if err := s.checkAuditDurability(); err != nil {
		return nil, err
	}
	entropy := o.Rand
	if entropy == nil {
		entropy = rand.Reader
	}

	s.rej = &rejector{
		logger: s.log, audit: s.audit, clock: s.clock,
		throttle: newAuditThrottle(10, 50, s.clock),
	}

	if cfg.RateLimit.Enabled {
		rl := cfg.RateLimit
		s.limiter = NewLimiter(rl.RequestsPerSecond, rl.Burst, rl.MaxClients, rl.IdleTTL.D(), s.clock)
	}
	if cfg.TLSEnabled() {
		rl, err := NewConfigCertReloader(cfg,
			ReloaderOptions{Clock: s.clock, Logger: s.log, Audit: s.audit})
		if err != nil {
			return nil, fmt.Errorf("server: tls: %w", err)
		}
		s.reloader = rl
	}

	s.handler = s.buildHandler(newIDSource(entropy))
	return s, nil
}

// ErrNonDurableAudit is returned when the audit sink does not declare itself
// durable and audit.allow_non_durable is not set.
var ErrNonDurableAudit = errors.New("server: audit sink is not durable")

// checkAuditDurability refuses a sink that cannot satisfy the AuditSink
// durability contract unless the operator explicitly allowed it.
func (s *Server) checkAuditDurability() error {
	if IsDurable(s.audit) {
		return nil
	}
	if !s.cfg.Audit.AllowNonDurable {
		return fmt.Errorf("%w; connect the audit ledger, or for development only set audit.allow_non_durable=true (--dev-allow-log-audit)", ErrNonDurableAudit)
	}
	return nil
}

// Handler returns the fully wrapped handler, for tests and embedding.
func (s *Server) Handler() http.Handler { return s.handler }

// AddReadinessCheck registers a named dependency check for /readyz. Names
// appear only in logs, never in responses.
func (s *Server) AddReadinessCheck(name string, fn ReadinessCheck) {
	s.checksMu.Lock()
	defer s.checksMu.Unlock()
	s.checks = append(s.checks, namedCheck{name, fn})
}

func (s *Server) buildHandler(ids *idSource) http.Handler {
	cfg := s.cfg.Server
	mux := http.NewServeMux()

	mux.Handle("/healthz", chain(http.HandlerFunc(s.handleHealth), allowMethods(s.rej, http.MethodGet)))
	mux.Handle("/readyz", chain(http.HandlerFunc(s.handleReady), allowMethods(s.rej, http.MethodGet)))
	mux.Handle("/version", chain(http.HandlerFunc(s.handleVersion), allowMethods(s.rej, http.MethodGet)))

	api := []middleware{allowMethods(s.rej, http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete)}
	if s.limiter != nil {
		api = append(api, rateLimit(s.limiter, s.rej))
	}
	api = append(api, withTimeout(cfg.RequestTimeout.D()))
	apiHandler := chain(http.HandlerFunc(s.handleAPIPlaceholder), api...)
	mux.Handle("/api/v1", apiHandler)
	mux.Handle("/api/v1/", apiHandler)

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, http.StatusNotFound, "not_found", "not found")
	})

	return chain(mux,
		requestContext(ids),
		accessLog(s.log, s.clock),
		recoverer(s.log, s.rej),
		securityHeaders(),
		hostAllowList(s.cfg.EffectiveAllowedHosts(), s.rej),
		bodyLimit(cfg.MaxBodyBytes, s.rej),
	)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleVersion tells unauthenticated callers only the product version.
// Commit, build date and Go version help an attacker pick exploits, so they
// are shown only in dev mode; authenticated operators will get them from the
// API later.
func (s *Server) handleVersion(w http.ResponseWriter, _ *http.Request) {
	body := map[string]string{"version": version.Version}
	if s.cfg.Server.DevMode {
		body["commit"], body["date"], body["go"] = version.Commit, version.Date, runtime.Version()
	}
	writeJSON(w, http.StatusOK, body)
}

// handleAPIPlaceholder answers 401 until authentication exists, and records
// the attempt as an authentication failure.
func (s *Server) handleAPIPlaceholder(w http.ResponseWriter, r *http.Request) {
	s.rej.emit(r.Context(), requestEvent(r, ActionAuthFailure, StatusDenied, "unauthenticated", "no credentials presented"), true)
	w.Header().Set("WWW-Authenticate", `Bearer realm="faithful-directory"`)
	writeError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
}

// handleReady reports overall readiness only, plus an "audit":"non_durable"
// marker while the development override is in effect so a probe or a person
// can see the server is not production-safe. Details go to the log. Results
// are cached briefly so unauthenticated callers cannot drive load onto the
// dependencies.
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	body := map[string]string{"status": "not_ready"}
	code := http.StatusServiceUnavailable
	if s.ready(r.Context()) {
		body["status"], code = "ready", http.StatusOK
	}
	if !IsDurable(s.audit) {
		body["audit"] = "non_durable"
	}
	writeJSON(w, code, body)
}

func (s *Server) ready(ctx context.Context) bool {
	if s.draining.Load() {
		return false
	}
	s.readyMu.Lock()
	defer s.readyMu.Unlock()
	if now := s.clock(); !s.readyAt.IsZero() && now.Sub(s.readyAt) < readinessCacheTTL {
		return s.readyResult
	}
	ok := s.runChecks(ctx)
	s.readyAt, s.readyResult = s.clock(), ok
	return ok
}

// runChecks runs every check concurrently, each bounded by the readiness
// timeout. A check that ignores its context is abandoned at the deadline
// (its goroutine finishes on its own); one that panics counts as failed.
func (s *Server) runChecks(ctx context.Context) bool {
	s.checksMu.RLock()
	checks := append([]namedCheck(nil), s.checks...)
	s.checksMu.RUnlock()

	type result struct {
		name string
		err  error
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.cfg.Server.ReadinessTimeout.D())
	defer cancel()
	results := make(chan result, len(checks))
	for _, c := range checks {
		go func() {
			defer func() {
				if p := recover(); p != nil {
					results <- result{c.name, fmt.Errorf("check panicked: %v", p)}
				}
			}()
			results <- result{c.name, c.fn(cctx)}
		}()
	}
	ok := true
	for range checks {
		select {
		case res := <-results:
			if res.err != nil {
				ok = false
				s.log.LogAttrs(ctx, slog.LevelWarn, "readiness check failed",
					slog.String("check", res.name), slog.String("error", res.err.Error()))
			}
		case <-cctx.Done():
			ok = false
			s.log.LogAttrs(ctx, slog.LevelWarn, "readiness checks timed out",
				slog.Duration("timeout", s.cfg.Server.ReadinessTimeout.D()))
			return ok
		}
	}
	return ok
}

// httpServer builds the net/http server with the configured limits.
func (s *Server) httpServer() *http.Server {
	c := s.cfg.Server
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: c.ReadHeaderTimeout.D(),
		ReadTimeout:       c.ReadTimeout.D(),
		WriteTimeout:      c.WriteTimeout.D(),
		IdleTimeout:       c.IdleTimeout.D(),
		MaxHeaderBytes:    c.MaxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
		// Without this, net/http answers "OPTIONS *" itself, before the
		// middleware: no security headers, access log or Host check.
		DisableGeneralOptionsHandler: true,
	}
	if s.reloader != nil {
		srv.TLSConfig = NewTLSConfig(s.cfg.TLS, s.reloader)
	}
	return srv
}

func (s *Server) startAttrs(ln net.Listener) map[string]string {
	return map[string]string{
		"listen": ln.Addr().String(), "tls": strconv.FormatBool(s.reloader != nil),
		"version": version.Version, "commit": version.Commit, "node": s.cfg.NodeID,
	}
}

// Run listens on the configured address and serves until ctx is canceled,
// then shuts down gracefully.
func (s *Server) Run(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.cfg.Server.Listen)
	if err != nil {
		return fmt.Errorf("server: listen: %w", err)
	}
	return s.Serve(ctx, ln)
}

// Serve serves on ln until ctx is canceled or the listener fails. Startup
// fails closed: if the audit sink rejects the startup events the listener is
// closed and nothing is served. On cancellation the server stops accepting
// connections and waits up to the configured shutdown timeout for in-flight
// requests, then closes them and returns ErrShutdownTimeout.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	bg := context.WithoutCancel(ctx)

	if !IsDurable(s.audit) {
		s.log.Warn("AUDIT IS NOT DURABLE: security events go to a sink with no durability or tamper evidence (audit.allow_non_durable is set); never run this way in production")
	}
	for _, w := range s.cfg.Meta.Warnings {
		s.log.Warn("configuration warning", slog.String("warning", w))
	}
	start := []AuditEvent{
		{Action: ActionConfigLoad, Status: StatusSuccess, Detail: "configuration loaded", Attrs: map[string]string{
			"source": s.cfg.Meta.Source, "config_sha256": s.cfg.Meta.Digest,
			"warnings": strconv.Itoa(len(s.cfg.Meta.Warnings)),
		}},
		{Action: ActionStart, Status: StatusSuccess, Detail: "server starting", Attrs: s.startAttrs(ln)},
	}
	for i := range start {
		start[i].Time = s.clock()
		if err := s.audit.Record(bg, start[i]); err != nil {
			if cerr := ln.Close(); cerr != nil {
				s.log.Warn("closing listener failed", slog.String("error", cerr.Error()))
			}
			return fmt.Errorf("server: audit sink rejected %s; refusing to start: %w", start[i].Action, err)
		}
	}

	srv := s.httpServer()
	useTLS := srv.TLSConfig != nil // read before Serve starts: net/http mutates TLSConfig
	errCh := make(chan error, 1)
	go func() {
		if useTLS {
			errCh <- srv.ServeTLS(ln, "", "")
		} else {
			errCh <- srv.Serve(ln)
		}
	}()
	s.log.Info("server listening", slog.String("addr", ln.Addr().String()), slog.Bool("tls", useTLS))

	select {
	case err := <-errCh:
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		s.recordStop(bg, StatusFailure, "serve_failed", "server stopped on error")
		return fmt.Errorf("server: serve: %w", err)
	case <-ctx.Done():
	}

	s.draining.Store(true)
	s.log.Info("shutdown initiated", slog.Duration("timeout", s.cfg.Server.ShutdownTimeout.D()))
	sctx, cancel := context.WithTimeout(bg, s.cfg.Server.ShutdownTimeout.D())
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		_ = srv.Close()
		s.awaitServe(errCh)
		s.recordStop(bg, StatusFailure, "shutdown_timeout", "graceful shutdown timed out; connections closed")
		return fmt.Errorf("%w: %w", ErrShutdownTimeout, err)
	}
	s.awaitServe(errCh)
	s.recordStop(bg, StatusSuccess, "", "server stopped")
	s.log.Info("shutdown complete")
	return nil
}

// awaitServe waits for the serve goroutine to return after a shutdown.
// http.ErrServerClosed is the expected result; anything else is logged.
func (s *Server) awaitServe(errCh <-chan error) {
	if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
		s.log.Warn("serve returned an unexpected error during shutdown", slog.String("error", err.Error()))
	}
}

func (s *Server) recordStop(ctx context.Context, status, code, detail string) {
	s.rej.emit(ctx, AuditEvent{Action: ActionStop, Status: status, StatusCode: code, Detail: detail,
		Attrs: map[string]string{"node": s.cfg.NodeID}}, false)
}

// SignalContext returns a context canceled by SIGINT or SIGTERM. Call stop
// to release the signal handler.
func SignalContext(parent context.Context) (ctx context.Context, stop context.CancelFunc) {
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}
