// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package logging

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)

// Options configures New.
type Options struct {
	// Writer receives JSON lines. Default os.Stderr.
	Writer io.Writer
	// Level is the minimum level. Default info.
	Level slog.Leveler
	// Service, Version and Node are added to every record.
	Service string
	Version string
	Node    string
}

// ParseLevel converts debug, info, warn or error (case-insensitive).
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return slog.LevelInfo, fmt.Errorf("unknown log level %q", s)
}

// New returns a redacting JSON logger with service, version and node fields.
func New(o Options) *slog.Logger {
	return slog.New(NewHandler(o))
}

// NewHandler returns the redacting handler used by New, for callers that
// need a slog.Handler (for example slog.NewLogLogger).
func NewHandler(o Options) slog.Handler {
	w := o.Writer
	if w == nil {
		w = os.Stderr
	}
	var lvl slog.Leveler = slog.LevelInfo
	if o.Level != nil {
		lvl = o.Level
	}
	inner := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: lvl})
	var h slog.Handler = &handler{inner: inner}
	var base []slog.Attr
	if o.Service != "" {
		base = append(base, slog.String("service", o.Service))
	}
	if o.Version != "" {
		base = append(base, slog.String("version", o.Version))
	}
	if o.Node != "" {
		base = append(base, slog.String("node", o.Node))
	}
	if len(base) > 0 {
		h = h.WithAttrs(base)
	}
	return h
}

// handler redacts records before delegating to the inner handler.
type handler struct {
	inner slog.Handler
	// all is set once WithGroup opened a sensitive group: every later
	// attribute is redacted regardless of its own key.
	all bool
}

func (h *handler) Enabled(ctx context.Context, l slog.Level) bool { return h.inner.Enabled(ctx, l) }

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	nr := slog.NewRecord(r.Time, r.Level, RedactString(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		nr.AddAttrs(h.redactAttr(a))
		return true
	})
	return h.inner.Handle(ctx, nr)
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	red := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		red[i] = h.redactAttr(a)
	}
	return &handler{inner: h.inner.WithAttrs(red), all: h.all}
}

func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return &handler{inner: h.inner.WithGroup(RedactString(name)), all: h.all || IsSensitiveKey(name)}
}

func (h *handler) redactAttr(a slog.Attr) slog.Attr {
	a.Value = a.Value.Resolve()
	// A key can itself carry a secret (a token used as a group name), so the
	// emitted key is redacted too; sensitivity is judged on the original.
	orig := a.Key
	a.Key = RedactString(orig)
	if h.all || IsSensitiveKey(orig) {
		return slog.String(a.Key, Redacted)
	}
	if omittedKeys[normalizeKey(orig)] {
		return slog.String(a.Key, Omitted)
	}
	switch a.Value.Kind() {
	case slog.KindGroup:
		group := a.Value.Group()
		out := make([]slog.Attr, len(group))
		for i, ga := range group {
			out[i] = h.redactAttr(ga)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(out...)}
	case slog.KindString:
		return slog.String(a.Key, RedactString(a.Value.String()))
	case slog.KindAny:
		return slog.Any(a.Key, redactValue(a.Value.Any(), 0))
	default: // ints, floats, bools, durations, times carry no secret text
		return a
	}
}
