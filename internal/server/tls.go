// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/faithful-oversight/faithful-directory/internal/config"
)

// expiryWarning is how far ahead of expiry a loaded certificate is flagged.
const expiryWarning = 7 * 24 * time.Hour

// cipherSuites is the TLS 1.2 allow-list: ECDHE key exchange with AEAD
// ciphers only. No RSA key exchange, no CBC, no 3DES or RC4. TLS 1.3 suites
// are fixed by Go and all acceptable.
var cipherSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
}

// NewTLSConfig builds the server TLS configuration: the configured minimum
// version (TLS 1.3 is always negotiated when the client supports it),
// modern cipher suites and curves, h2 and http/1.1, and certificates served
// through rl so renewed files take effect without a restart.
func NewTLSConfig(cfg config.TLSConfig, rl *CertReloader) *tls.Config {
	minVersion := uint16(tls.VersionTLS12)
	if cfg.MinVersion == "1.3" {
		minVersion = tls.VersionTLS13
	}
	return &tls.Config{
		MinVersion:       minVersion,
		CipherSuites:     append([]uint16(nil), cipherSuites...),
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384},
		NextProtos:       []string{"h2", "http/1.1"},
		GetCertificate:   rl.GetCertificate,
	}
}

// ReloaderOptions are the optional dependencies of a CertReloader.
type ReloaderOptions struct {
	Clock  func() time.Time
	Logger *slog.Logger
	Audit  AuditSink
	// AuditTimeout bounds each delivery of a reload event to Audit (default
	// 5s). It has no effect when Audit is already a server-bounded sink.
	AuditTimeout time.Duration
	// TrustedDirs (config secrets.trusted_dirs) are the directories a
	// symlinked key may resolve into; empty refuses a symlinked key.
	TrustedDirs []string
}

type fileStamp struct {
	info os.FileInfo
}

func (s fileStamp) same(cur os.FileInfo) bool {
	return s.info != nil && os.SameFile(s.info, cur) && s.info.ModTime().Equal(cur.ModTime()) && s.info.Size() == cur.Size()
}

// CertReloader serves a certificate from files and picks up changes without
// a restart, supporting automatic certificate renewal. Files are checked at
// most once per interval, at handshake time. A failed reload (for example a
// half-written file or a key that does not match) keeps the previous
// certificate serving and is retried at the next check; it is logged and
// audited. Auditing never runs on the handshake path: events are queued and a
// background goroutine delivers them through a bounded, contained sink (see
// guardedSink), so a stuck sink cannot delay or stall a handshake.
type CertReloader struct {
	certFile, keyFile string
	interval          time.Duration
	clock             func() time.Time
	log               *slog.Logger
	audit             AuditSink
	trustedDirs       []string

	auditMu      sync.Mutex
	auditQ       []AuditEvent
	auditActive  bool
	auditWG      sync.WaitGroup
	auditDropped atomic.Uint64

	mu        sync.Mutex
	cert      *tls.Certificate
	certStamp fileStamp
	keyStamp  fileStamp
	lastCheck time.Time
}

// NewCertReloader loads the initial certificate; it fails if the pair cannot
// be loaded or the key file permissions are unsafe.
func NewCertReloader(certFile, keyFile string, interval time.Duration, o ReloaderOptions) (*CertReloader, error) {
	if o.Clock == nil {
		o.Clock = defaultClock
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Audit == nil {
		o.Audit = NopAuditSink{}
	}
	if o.AuditTimeout <= 0 {
		o.AuditTimeout = defaultAuditTimeout
	}
	r := &CertReloader{
		certFile: certFile, keyFile: keyFile, interval: interval,
		clock: o.Clock, log: o.Logger, audit: newGuardedSink(o.Audit, o.AuditTimeout), trustedDirs: o.TrustedDirs,
	}
	if _, err := r.load(); err != nil {
		return nil, err
	}
	r.lastCheck = r.clock()
	return r, nil
}

// NewConfigCertReloader builds the reloader for the configured TLS pair. Start-up
// and --check-config both call it, so the two apply the same key-file policy
// (including secrets.trusted_dirs) and cannot drift apart. The trusted
// directories always come from cfg; any value in o.TrustedDirs is replaced.
func NewConfigCertReloader(cfg *config.Config, o ReloaderOptions) (*CertReloader, error) {
	o.TrustedDirs = cfg.Secrets.TrustedDirs
	if o.AuditTimeout <= 0 {
		o.AuditTimeout = cfg.Audit.RecordTimeout.D()
	}
	return NewCertReloader(cfg.TLS.CertFile, cfg.TLS.KeyFile, cfg.TLS.ReloadInterval.D(), o)
}

// load reads and installs the pair. On success it returns the audit event
// to emit once the lock is released.
func (r *CertReloader) load() (AuditEvent, error) {
	certInfo, err := os.Stat(r.certFile)
	if err != nil {
		return AuditEvent{}, fmt.Errorf("stat certificate: %w", err)
	}
	keyInfo, err := os.Stat(r.keyFile)
	if err != nil {
		return AuditEvent{}, fmt.Errorf("stat key: %w", err)
	}
	// The key is read through the checked handle (no unexpected symlink, mode and owner
	// verified on the descriptor that is read), then parsed from memory, so a
	// file swap cannot slip an unchecked key past the permission check.
	keyPEM, err := config.ReadSecretFileTrusted(r.keyFile, r.trustedDirs)
	if err != nil {
		return AuditEvent{}, fmt.Errorf("tls key file: %w", err)
	}
	certPEM, err := readCertFile(r.certFile)
	if err != nil {
		return AuditEvent{}, fmt.Errorf("read certificate: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return AuditEvent{}, fmt.Errorf("load certificate pair: %w", err)
	}
	r.cert = &pair
	r.certStamp, r.keyStamp = fileStamp{certInfo}, fileStamp{keyInfo}

	attrs := map[string]string{}
	if leaf := pair.Leaf; leaf != nil {
		attrs["serial"] = leaf.SerialNumber.Text(16)
		attrs["not_after"] = leaf.NotAfter.UTC().Format(time.RFC3339)
		attrs["subject"] = leaf.Subject.String()
		if remaining := leaf.NotAfter.Sub(r.clock()); remaining < expiryWarning {
			r.log.Warn("tls certificate expires soon or has expired",
				slog.String("not_after", attrs["not_after"]), slog.Duration("remaining", remaining.Round(time.Minute)))
		}
	}
	return AuditEvent{Action: ActionTLSReload, Status: StatusSuccess, Detail: "certificate loaded", Attrs: attrs}, nil
}

// maxCertBytes bounds the certificate chain file.
const maxCertBytes = 1 << 20

// readCertFile reads a (public) certificate chain, bounded in size.
func readCertFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-supplied path; the certificate is public
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxCertBytes))
}

// maxPendingReloadAudits bounds the reload events waiting for delivery. Reloads
// happen at most once per interval, so a full queue means the sink has been
// stuck for a long time; further events are dropped, logged and counted.
const maxPendingReloadAudits = 8

// GetCertificate implements tls.Config.GetCertificate. It never waits for the
// audit sink: a reload event is queued for background delivery.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert, ev := r.refresh()
	if ev != nil {
		ev.Time = r.clock()
		r.enqueueAudit(*ev)
	}
	return cert, nil
}

// enqueueAudit queues ev and makes sure one delivery goroutine is running. At
// most one such goroutine exists at a time, and it exits when the queue is
// empty.
func (r *CertReloader) enqueueAudit(ev AuditEvent) {
	r.auditMu.Lock()
	defer r.auditMu.Unlock()
	if len(r.auditQ) >= maxPendingReloadAudits {
		r.auditDropped.Add(1)
		r.log.Error("tls reload audit event dropped: the audit queue is full",
			slog.String("action", ev.Action), slog.String("status", ev.Status))
		return
	}
	r.auditQ = append(r.auditQ, ev)
	if r.auditActive {
		return
	}
	r.auditActive = true
	r.auditWG.Add(1)
	go r.drainAudit()
}

func (r *CertReloader) drainAudit() {
	defer r.auditWG.Done()
	for {
		r.auditMu.Lock()
		if len(r.auditQ) == 0 {
			r.auditActive = false
			r.auditMu.Unlock()
			return
		}
		ev := r.auditQ[0]
		r.auditQ = r.auditQ[1:]
		r.auditMu.Unlock()
		// The sink is bounded by its own deadline (see newGuardedSink).
		if err := r.audit.Record(context.Background(), ev); err != nil {
			r.log.Error("audit sink failed", slog.String("action", ev.Action), slog.String("error", err.Error()))
		}
	}
}

// flushAudit waits until the queued reload events have been delivered or
// dropped. For tests; delivery is bounded, so it always returns.
func (r *CertReloader) flushAudit() { r.auditWG.Wait() }

// refresh checks the files when the interval has elapsed. Auditing happens
// in the caller, outside the lock, so a slow sink cannot stall handshakes.
func (r *CertReloader) refresh() (*tls.Certificate, *AuditEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock()
	if now.Sub(r.lastCheck) < r.interval {
		return r.cert, nil
	}
	r.lastCheck = now

	certInfo, cerr := os.Stat(r.certFile)
	keyInfo, kerr := os.Stat(r.keyFile)
	if cerr == nil && kerr == nil && r.certStamp.same(certInfo) && r.keyStamp.same(keyInfo) {
		return r.cert, nil
	}
	ev, err := r.load()
	if err != nil {
		r.log.Error("tls certificate reload failed; continuing with previous certificate", slog.String("error", err.Error()))
		return r.cert, &AuditEvent{
			Action: ActionTLSReload, Status: StatusFailure, StatusCode: "reload_failed",
			Detail: "certificate reload failed; previous certificate retained",
		}
	}
	r.log.Info("tls certificate reloaded",
		slog.String("serial", ev.Attrs["serial"]), slog.String("not_after", ev.Attrs["not_after"]))
	return r.cert, &ev
}
