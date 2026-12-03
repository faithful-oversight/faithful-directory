// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"log/slog"
	"time"
)

// Audit action names emitted by the server. Each is an entry in the
// internal/audit catalog under the same name; audit_catalog_test.go fails if
// one is added here without a catalog entry.
const (
	ActionConfigLoad      = "server.config.load"
	ActionStart           = "server.start"
	ActionStop            = "server.stop"
	ActionPanic           = "server.panic"
	ActionTLSReload       = "server.tls.reload"
	ActionAuthFailure     = "auth.failure"
	ActionRequestRejected = "request.rejected"
)

// Audit outcomes.
const (
	StatusSuccess = "success"
	StatusFailure = "failure"
	StatusDenied  = "denied"
)

// AuditEvent is the server's view of a security-relevant event. The
// integration step converts it into an internal/audit event. Fields never
// contain secrets, request bodies or query strings.
type AuditEvent struct {
	Time          time.Time
	Action        string
	Status        string
	StatusCode    string // machine code, for example "rate_limited"
	Detail        string // short fixed phrase
	RequestID     string
	CorrelationID string
	Traceparent   string
	SrcIP         string
	Method        string
	Path          string // path only, never the query
	Attrs         map[string]string
}

// AuditSink receives AuditEvents. Implementations must be safe for
// concurrent use. A returned error means the event was NOT durably
// recorded; the server fails closed on startup and logs the failure
// elsewhere. A nil error means "durably recorded" only for a
// DurableAuditSink whose Durable method returns true; the server refuses any
// other sink unless audit.allow_non_durable is set.
type AuditSink interface {
	Record(ctx context.Context, e AuditEvent) error
}

// DurableAuditSink is an AuditSink that states it keeps its events durably
// and tamper-evidently (the audit ledger). A nil error from Record only
// means "durably recorded" for a sink that returns true from Durable. Any
// other sink, including one that does not implement this interface, is
// treated as non-durable and refused unless the operator sets
// audit.allow_non_durable.
type DurableAuditSink interface {
	AuditSink
	Durable() bool
}

// IsDurable reports whether sink declares itself durable.
func IsDurable(sink AuditSink) bool {
	d, ok := sink.(DurableAuditSink)
	return ok && d.Durable()
}

// NopAuditSink discards events. Use it only in tests. It is not durable.
type NopAuditSink struct{}

// Record implements AuditSink.
func (NopAuditSink) Record(context.Context, AuditEvent) error { return nil }

// LogAuditSink writes events to a logger under the "audit" group. It is the
// interim sink until the ledger is connected; it provides no tamper
// evidence. It is NOT durable: a nil error from Record means only "the line
// was handed to the logger", so the server refuses it unless
// audit.allow_non_durable is set.
type LogAuditSink struct{ Logger *slog.Logger }

// Durable reports false: a log line is not a durable audit record.
func (LogAuditSink) Durable() bool { return false }

// Record implements AuditSink.
func (s LogAuditSink) Record(ctx context.Context, e AuditEvent) error {
	attrs := []any{
		slog.String("action", e.Action), slog.String("status", e.Status),
		slog.String("status_code", e.StatusCode), slog.String("detail", e.Detail),
		slog.String("request_id", e.RequestID), slog.String("correlation_id", e.CorrelationID),
		slog.String("src_ip", e.SrcIP), slog.String("method", e.Method), slog.String("path", e.Path),
	}
	if e.Traceparent != "" {
		attrs = append(attrs, slog.String("traceparent", e.Traceparent))
	}
	for k, v := range e.Attrs {
		attrs = append(attrs, slog.String("attr_"+k, v))
	}
	s.Logger.LogAttrs(ctx, slog.LevelInfo, "audit event", slog.Group("audit", attrs...))
	return nil
}
