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

// maxConcurrentChecks bounds how many readiness checks run at the same time.
// Each registered check also has at most one execution outstanding, so the
// goroutines readiness can hold is bounded by the number of registered checks
// no matter how often /readyz is called.
const maxConcurrentChecks = 8

// defaultAuditTimeout is used when the configuration carries no
// audit.record_timeout (a Config built by hand rather than loaded).
const defaultAuditTimeout = 5 * time.Second

// ReadinessCheck reports whether a dependency is usable. It must honor ctx.
// A check that does not is still contained: see Server.AddReadinessCheck.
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
	guard    *guardedSink // audit is the same sink, bounded; kept for its counters
	rej      *rejector
	limiter  *Limiter
	reloader *CertReloader
	handler  http.Handler

	draining atomic.Bool

	checksMu sync.RWMutex
	checks   []*registeredCheck
	// checkBase is the parent of every check execution; Serve cancels it when
	// shutdown begins so cooperative checks stop.
	checkBase    context.Context
	cancelChecks context.CancelFunc
	checkSem     chan struct{}

	readyMu     sync.Mutex
	readyAt     time.Time
	readyResult bool
}

// registeredCheck is a readiness check and its single outstanding execution.
type registeredCheck struct {
	name string
	fn   ReadinessCheck

	mu  sync.Mutex
	run *checkRun // nil when no execution is outstanding
}

// checkRun is one execution of a check. ctx ends at the readiness timeout or
// when the server shuts down. err is valid once done is closed.
type checkRun struct {
	ctx  context.Context
	done chan struct{}
	err  error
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
	// Every server audit delivery goes through one bounded, contained sink.
	timeout := cfg.Audit.RecordTimeout.D()
	if timeout <= 0 {
		timeout = defaultAuditTimeout
	}
	s.guard = newGuardedSink(s.audit, timeout)
	s.audit = s.guard
	s.checkBase, s.cancelChecks = context.WithCancel(context.Background())
	s.checkSem = make(chan struct{}, maxConcurrentChecks)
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
	return CheckAuditDurability(s.audit, s.cfg)
}

// CheckAuditDurability is the single decision start-up uses to accept or
// refuse an audit sink: nil if sink is durable or the configuration allows a
// non-durable one, otherwise an error wrapping ErrNonDurableAudit. New and
// the --check-config command both call it so they cannot disagree.
func CheckAuditDurability(sink AuditSink, cfg *config.Config) error {
	if IsDurable(sink) {
		return nil
	}
	if !cfg.Audit.AllowNonDurable {
		return fmt.Errorf("%w; connect the audit ledger, or for development only set audit.allow_non_durable=true (--dev-allow-log-audit)", ErrNonDurableAudit)
	}
	return nil
}

// Handler returns the fully wrapped handler, for tests and embedding.
func (s *Server) Handler() http.Handler { return s.handler }

// AddReadinessCheck registers a named dependency check for /readyz. Names
// appear only in logs, never in responses.
//
// A check runs at most once at a time. If it has not returned by the
// readiness timeout it is reported as not ready, and while it is still
// running every later /readyz call reports it as not ready at once without
// starting another execution. It becomes ready again the next time it is
// run after it returns. A check that ignores its context therefore costs one
// goroutine, not one per probe.
func (s *Server) AddReadinessCheck(name string, fn ReadinessCheck) {
	s.checksMu.Lock()
	defer s.checksMu.Unlock()
	s.checks = append(s.checks, &registeredCheck{name: name, fn: fn})
}

// AuditStats returns the delivery counters of the server's audit sink,
// including deliveries that timed out, calls abandoned inside a sink that
// ignored cancellation, deliveries refused while one was abandoned, and TLS
// reload events dropped because the reload audit queue was full.
func (s *Server) AuditStats() AuditStats {
	st := s.guard.Stats()
	if s.reloader != nil {
		st.TLSReloadDropped = s.reloader.auditDropped.Load()
	}
	return st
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
	ok, complete := s.runChecks(ctx)
	if !complete {
		return false // the caller went away; do not cache a result nobody waited for
	}
	s.readyAt, s.readyResult = s.clock(), ok
	return ok
}

// startCheck returns the outstanding execution of c, starting one only if
// there is none. started reports whether this call started it.
func (s *Server) startCheck(c *registeredCheck) (run *checkRun, started bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.run != nil {
		return c.run, false
	}
	ctx, cancel := context.WithTimeout(s.checkBase, s.cfg.Server.ReadinessTimeout.D())
	run = &checkRun{ctx: ctx, done: make(chan struct{})}
	c.run = run
	go func() {
		defer func() {
			if p := recover(); p != nil {
				run.err = fmt.Errorf("check panicked: %v", p)
			}
			c.mu.Lock()
			c.run = nil
			c.mu.Unlock()
			// done closes before the context is canceled, so a waiter that
			// sees the context end can tell a finished check from a stuck one.
			close(run.done)
			cancel()
		}()
		select {
		case s.checkSem <- struct{}{}:
			defer func() { <-s.checkSem }()
		case <-ctx.Done():
			run.err = errors.New("check not started: too many checks running")
			return
		}
		run.err = c.fn(ctx)
	}()
	return run, true
}

// runChecks runs every registered check, each with at most one execution
// outstanding and at most maxConcurrentChecks running at once, and reports
// whether all are ready. complete is false when ctx ended before the answer
// was known.
//
// A check still running past the readiness timeout counts as not ready; its
// goroutine is left to finish and is reused, not duplicated, by later calls.
// One that panics counts as failed.
func (s *Server) runChecks(ctx context.Context) (ok, complete bool) {
	s.checksMu.RLock()
	checks := append([]*registeredCheck(nil), s.checks...)
	s.checksMu.RUnlock()

	runs := make([]*checkRun, len(checks))
	started := make([]bool, len(checks))
	for i, c := range checks {
		// An execution outlives the request that started it, so it is parented
		// on checkBase, not on ctx.
		runs[i], started[i] = s.startCheck(c) //nolint:contextcheck // see above
	}
	ok = true
	for i, run := range runs {
		select {
		case <-run.done:
		case <-run.ctx.Done():
			select {
			case <-run.done:
			default:
				ok = false
				msg := "readiness check timed out"
				if !started[i] {
					msg = "readiness check still running from an earlier request"
				}
				s.log.LogAttrs(ctx, slog.LevelWarn, msg,
					slog.String("check", checks[i].name), slog.Duration("timeout", s.cfg.Server.ReadinessTimeout.D()))
				continue
			}
		case <-ctx.Done():
			return false, false
		}
		if run.err != nil {
			ok = false
			s.log.LogAttrs(ctx, slog.LevelWarn, "readiness check failed",
				slog.String("check", checks[i].name), slog.String("error", run.err.Error()))
		}
	}
	return ok, true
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

// Serve serves on ln until ctx is canceled or the listener fails.
//
// Startup fails closed. The startup events must be recorded within
// audit.record_timeout in total; if the sink rejects them, does not answer in
// time, or ctx is canceled first, the listener is closed, nothing is served,
// and the error wraps the cause (ErrAuditTimeout for a missed deadline).
//
// On cancellation the server stops accepting connections and waits for
// in-flight requests, then closes them and returns ErrShutdownTimeout if
// they did not finish. The whole shutdown, including the stop event, is
// bounded by server.shutdown_timeout: the stop event is reserved up to
// audit.record_timeout (never more than half of the shutdown timeout) of
// that time, and draining gets the rest. If the stop event is not recorded
// the returned error wraps ErrStopNotRecorded, so a failed audit is never
// reported as a clean stop.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	defer s.cancelChecks()
	bg := context.WithoutCancel(ctx)

	if !IsDurable(s.audit) {
		s.log.Warn("AUDIT IS NOT DURABLE: security events go to a sink with no durability or tamper evidence (audit.allow_non_durable is set); never run this way in production")
	}
	for _, w := range s.cfg.Meta.Warnings {
		s.log.Warn("configuration warning", slog.String("warning", w))
	}
	if err := s.recordStartup(ctx, ln); err != nil {
		if cerr := ln.Close(); cerr != nil {
			s.log.Warn("closing listener failed", slog.String("error", cerr.Error()))
		}
		return err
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
		serr := s.recordStop(bg, wallNow().Add(s.stopReserve()), StatusFailure, "serve_failed", "server stopped on error")
		return errors.Join(fmt.Errorf("server: serve: %w", err), serr)
	case <-ctx.Done():
	}

	s.draining.Store(true)
	s.cancelChecks()
	shutdownTimeout := s.cfg.Server.ShutdownTimeout.D()
	exitBy := wallNow().Add(shutdownTimeout)
	// The stop event gives up one grace period early, so the delivery's own
	// grace and scheduling jitter still end before exitBy.
	stopBy := exitBy.Add(-2 * auditGrace)
	s.log.Info("shutdown initiated", slog.Duration("timeout", shutdownTimeout))
	sctx, cancel := context.WithDeadline(bg, exitBy.Add(-s.stopReserve()))
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		_ = srv.Close()
		s.awaitServe(errCh)
		serr := s.recordStop(bg, stopBy, StatusFailure, "shutdown_timeout", "graceful shutdown timed out; connections closed")
		return errors.Join(fmt.Errorf("%w: %w", ErrShutdownTimeout, err), serr)
	}
	s.awaitServe(errCh)
	serr := s.recordStop(bg, stopBy, StatusSuccess, "", "server stopped")
	if serr != nil {
		return serr
	}
	s.log.Info("shutdown complete")
	return nil
}

// stopReserve is the part of the shutdown timeout set aside for recording the
// stop event: the record timeout plus its grace, but at most half.
func (s *Server) stopReserve() time.Duration {
	return min(s.guard.timeout+auditGrace, s.cfg.Server.ShutdownTimeout.D()/2)
}

// recordStartup records the configuration-load and start events, all within
// one record timeout. Any failure, including cancellation, is returned as a
// refusal to start.
func (s *Server) recordStartup(ctx context.Context, ln net.Listener) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("server: canceled before the startup events were recorded; refusing to start: %w", err)
	}
	start := []AuditEvent{
		{Action: ActionConfigLoad, Status: StatusSuccess, Detail: "configuration loaded", Attrs: map[string]string{
			"source": s.cfg.Meta.Source, "config_sha256": s.cfg.Meta.Digest,
			"warnings": strconv.Itoa(len(s.cfg.Meta.Warnings)),
		}},
		{Action: ActionStart, Status: StatusSuccess, Detail: "server starting", Attrs: s.startAttrs(ln)},
	}
	sctx, cancel := context.WithTimeout(ctx, s.guard.timeout)
	defer cancel()
	for i := range start {
		start[i].Time = s.clock()
		if err := s.audit.Record(sctx, start[i]); err != nil {
			return fmt.Errorf("server: audit sink rejected %s; refusing to start: %w", start[i].Action, err)
		}
	}
	return nil
}

// awaitServe waits for the serve goroutine to return after a shutdown.
// http.ErrServerClosed is the expected result; anything else is logged.
func (s *Server) awaitServe(errCh <-chan error) {
	if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
		s.log.Warn("serve returned an unexpected error during shutdown", slog.String("error", err.Error()))
	}
}

// recordStop records the stop event, giving up at deadline (and sooner if the
// sink is slower than audit.record_timeout). It returns nil only if the sink
// accepted the event; otherwise the error wraps ErrStopNotRecorded and is
// also logged. It never blocks past the deadline plus the delivery grace.
func (s *Server) recordStop(ctx context.Context, deadline time.Time, status, code, detail string) error {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	ev := AuditEvent{Time: s.clock(), Action: ActionStop, Status: status, StatusCode: code, Detail: detail,
		Attrs: map[string]string{"node": s.cfg.NodeID}}
	if err := s.audit.Record(ctx, ev); err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "audit sink did not record the stop event",
			slog.String("error", err.Error()))
		return fmt.Errorf("%w: %w", ErrStopNotRecorded, err)
	}
	return nil
}

// SignalContext returns a context canceled by SIGINT or SIGTERM. Call stop
// to release the signal handler.
func SignalContext(parent context.Context) (ctx context.Context, stop context.CancelFunc) {
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}
