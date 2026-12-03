// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/faithful-oversight/faithful-directory/internal/correlation"
	"github.com/faithful-oversight/faithful-directory/internal/logging"
)

// Header names used for request correlation.
const (
	HeaderRequestID     = "X-Request-ID"
	HeaderCorrelationID = "X-Correlation-ID"
	HeaderTraceparent   = "Traceparent"
)

// ContentSecurityPolicy is sent on every response. There is no inline script
// or style allowance; the UI must be built to comply.
const ContentSecurityPolicy = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"

type middleware func(http.Handler) http.Handler

type ctxKey int

const (
	keyRequestID ctxKey = iota
	keyCorrelationID
	keyTraceparent
)

// ctxString returns the string stored under key, or "".
func ctxString(ctx context.Context, key ctxKey) string {
	if s, ok := ctx.Value(key).(string); ok {
		return s
	}
	return ""
}

// RequestIDFrom returns the server-generated request ID, or "".
func RequestIDFrom(ctx context.Context) string { return ctxString(ctx, keyRequestID) }

// CorrelationIDFrom returns the validated correlation ID (FD-<digits>), or "".
func CorrelationIDFrom(ctx context.Context) string { return ctxString(ctx, keyCorrelationID) }

// TraceparentFrom returns the validated inbound W3C traceparent, or "".
func TraceparentFrom(ctx context.Context) string { return ctxString(ctx, keyTraceparent) }

// idSource generates request and correlation IDs from an injectable reader.
type idSource struct {
	mu  sync.Mutex
	r   io.Reader
	seq atomic.Uint64
}

func newIDSource(r io.Reader) *idSource { return &idSource{r: r} }

func (s *idSource) read(n int) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := make([]byte, n)
	_, err := io.ReadFull(s.r, b)
	return b, err == nil
}

// requestID returns 32 hex characters, or a counter-based fallback if the
// entropy source fails.
func (s *idSource) requestID() string {
	if b, ok := s.read(16); ok {
		return hex.EncodeToString(b)
	}
	return fmt.Sprintf("fallback-%d", s.seq.Add(1))
}

// correlationID returns FD- followed by up to 12 digits.
func (s *idSource) correlationID() string {
	if b, ok := s.read(8); ok {
		return "FD-" + strconv.FormatUint(binary.BigEndian.Uint64(b)%1_000_000_000_000, 10)
	}
	return "FD-" + strconv.FormatUint(s.seq.Add(1)%1_000_000_000_000, 10)
}

// singleHeader returns the header value only when exactly one is present.
func singleHeader(h http.Header, name string) string {
	v := h.Values(name)
	if len(v) != 1 {
		return ""
	}
	return v[0]
}

// requestContext assigns IDs, exposes them on the response and stores them
// in the request context.
func requestContext(ids *idSource) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rid := ids.requestID() // never taken from the client
			cid := singleHeader(r.Header, HeaderCorrelationID)
			if !correlation.ValidID(cid) {
				cid = ids.correlationID()
			}
			// Only the canonical 55-byte form is stored or forwarded; any
			// vendor extension a future-version header carries is dropped.
			tp, _ := correlation.Canonical(singleHeader(r.Header, HeaderTraceparent))
			w.Header().Set(HeaderRequestID, rid)
			w.Header().Set(HeaderCorrelationID, cid)
			ctx := context.WithValue(r.Context(), keyRequestID, rid)
			ctx = context.WithValue(ctx, keyCorrelationID, cid)
			if tp != "" {
				ctx = context.WithValue(ctx, keyTraceparent, tp)
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// statusWriter records the status and size of a response.
type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func remoteIP(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

// accessLog writes one structured line per request: method, path, redacted
// query, status, size, duration and IDs. It never logs request bodies,
// headers other than User-Agent, or unredacted query strings.
func accessLog(logger *slog.Logger, clock func() time.Time) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := clock()
			sw := &statusWriter{ResponseWriter: w}
			defer writeAccessLog(logger, r, sw, clock, start)
			next.ServeHTTP(sw, r)
		})
	}
}

// accessLevel maps a response to a log level; probes log at debug so they do
// not drown real traffic.
func accessLevel(path string, status int) slog.Level {
	switch {
	case path == "/healthz" || path == "/readyz":
		return slog.LevelDebug
	case status >= http.StatusInternalServerError:
		return slog.LevelError
	case status >= http.StatusBadRequest:
		return slog.LevelWarn
	}
	return slog.LevelInfo
}

// writeAccessLog emits the access log line. It is deferred, so it runs even
// when the handler aborts, and reads the final status from sw.
func writeAccessLog(logger *slog.Logger, r *http.Request, sw *statusWriter, clock func() time.Time, start time.Time) {
	ctx := r.Context()
	attrs := []slog.Attr{
		slog.String("method", truncate(r.Method, 16)),
		slog.String("path", truncate(r.URL.Path, 2048)),
		slog.String("query", logging.RedactQuery(r.URL.RawQuery)),
		slog.Int("status", sw.status),
		slog.Int64("bytes", sw.bytes),
		slog.Float64("duration_ms", float64(clock().Sub(start).Microseconds())/1000),
		slog.String("remote_ip", remoteIP(r.RemoteAddr)),
		slog.String("request_id", RequestIDFrom(ctx)),
		slog.String("correlation_id", CorrelationIDFrom(ctx)),
		slog.String("user_agent", truncate(r.UserAgent(), 256)),
		slog.String("proto", r.Proto),
		slog.Bool("tls", r.TLS != nil),
	}
	if tp := TraceparentFrom(ctx); tp != "" {
		attrs = append(attrs, slog.String("traceparent", tp))
	}
	logger.LogAttrs(ctx, accessLevel(r.URL.Path, sw.status), "http request", attrs...)
}

// errorBody is the JSON shape of every error response.
type errorBody struct {
	Error         string `json:"error"`
	Message       string `json:"message"`
	RequestID     string `json:"request_id,omitempty"`
	CorrelationID string `json:"correlation_id,omitempty"`
}

// writeJSON writes v as JSON with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil { // only possible for unencodable values, which no caller passes
		status, body = http.StatusInternalServerError, []byte(`{"error":"internal_error","message":"internal error"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, "%s\n", body) // a failed write to the client has no recovery
}

// writeError writes a JSON error carrying a fixed code and message and the
// request IDs. Messages must be fixed phrases; never pass user input.
func writeError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	writeJSON(w, status, errorBody{
		Error: code, Message: message,
		RequestID: RequestIDFrom(r.Context()), CorrelationID: CorrelationIDFrom(r.Context()),
	})
}

// auditThrottle bounds how many audit events rejected requests may produce,
// so an attacker cannot turn rejections into audit-pipeline load (threat
// D3). Allowed events carry the number suppressed since the previous one.
type auditThrottle struct {
	mu         sync.Mutex
	tokens     float64
	last       time.Time
	rate       float64
	burst      float64
	suppressed int
	clock      func() time.Time
}

func newAuditThrottle(rate float64, burst int, clock func() time.Time) *auditThrottle {
	return &auditThrottle{tokens: float64(burst), last: clock(), rate: rate, burst: float64(burst), clock: clock}
}

// allow reports whether to emit, and how many events were suppressed since
// the last emitted one.
func (t *auditThrottle) allow() (emit bool, suppressed int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.clock()
	if el := now.Sub(t.last).Seconds(); el > 0 {
		t.tokens = min(t.burst, t.tokens+el*t.rate)
	}
	t.last = now
	if t.tokens < 1 {
		t.suppressed++
		return false, 0
	}
	t.tokens--
	suppressed = t.suppressed
	t.suppressed = 0
	return true, suppressed
}

// rejector writes rejection responses and records audit events.
type rejector struct {
	logger   *slog.Logger
	audit    AuditSink
	throttle *auditThrottle
	clock    func() time.Time
}

// emit records an event, throttled when throttled is true. Sink failures are
// logged; callers that must fail closed use the sink directly.
func (j *rejector) emit(ctx context.Context, e AuditEvent, throttled bool) {
	if throttled {
		ok, suppressed := j.throttle.allow()
		if !ok {
			return
		}
		if suppressed > 0 {
			if e.Attrs == nil {
				e.Attrs = map[string]string{}
			}
			e.Attrs["suppressed_events"] = strconv.Itoa(suppressed)
		}
	}
	if e.Time.IsZero() {
		e.Time = j.clock()
	}
	if err := j.audit.Record(ctx, e); err != nil {
		j.logger.LogAttrs(ctx, slog.LevelError, "audit sink failed",
			slog.String("action", e.Action), slog.String("error", err.Error()))
	}
}

// requestEvent fills the request-derived fields of an AuditEvent.
func requestEvent(r *http.Request, action, status, code, detail string) AuditEvent {
	ctx := r.Context()
	return AuditEvent{
		Action: action, Status: status, StatusCode: code, Detail: detail,
		RequestID: RequestIDFrom(ctx), CorrelationID: CorrelationIDFrom(ctx), Traceparent: TraceparentFrom(ctx),
		SrcIP: remoteIP(r.RemoteAddr), Method: truncate(r.Method, 16), Path: truncate(r.URL.Path, 512),
	}
}

// reject answers with a JSON error and records a throttled audit event.
func (j *rejector) reject(w http.ResponseWriter, r *http.Request, status int, code, detail string) {
	j.emit(r.Context(), requestEvent(r, ActionRequestRejected, StatusDenied, code, detail), true)
	writeError(w, r, status, code, detail)
}

// recoverer turns panics into a generic 500. The panic value and stack are
// logged (through the redacting handler) and audited, never sent to the
// client. http.ErrAbortHandler is re-panicked so net/http can abort the
// connection as intended.
func recoverer(logger *slog.Logger, rej *rejector) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sw, ok := w.(*statusWriter)
			if !ok {
				sw = &statusWriter{ResponseWriter: w}
			}
			defer func() {
				if rec := recover(); rec != nil {
					handlePanic(logger, rej, sw, r, rec)
				}
			}()
			next.ServeHTTP(sw, r)
		})
	}
}

// handlePanic logs and audits a recovered panic and, if nothing has been
// sent yet, answers 500.
func handlePanic(logger *slog.Logger, rej *rejector, sw *statusWriter, r *http.Request, rec any) {
	if rec == http.ErrAbortHandler { //nolint:errorlint // sentinel compared by identity, as net/http does
		panic(rec)
	}
	ctx := r.Context()
	logger.LogAttrs(ctx, slog.LevelError, "panic recovered",
		slog.String("panic", fmt.Sprint(rec)),
		slog.String("stack", string(debug.Stack())),
		slog.String("request_id", RequestIDFrom(ctx)),
		slog.String("path", truncate(r.URL.Path, 2048)))
	rej.emit(ctx, requestEvent(r, ActionPanic, StatusFailure, "panic", "handler panic recovered"), true)
	if sw.status == 0 {
		writeError(sw, r, http.StatusInternalServerError, "internal_error", "internal error")
	}
}

// securityHeaders sets the response headers every endpoint needs. HSTS is
// sent only on TLS connections. Cache-Control: no-store applies to every
// response while the server has no static assets.
func securityHeaders() middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Content-Security-Policy", ContentSecurityPolicy)
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()")
			h.Set("Cross-Origin-Opener-Policy", "same-origin")
			h.Set("Cross-Origin-Resource-Policy", "same-origin")
			h.Set("Cache-Control", "no-store")
			if r.TLS != nil {
				h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
			}
			next.ServeHTTP(w, r)
		})
	}
}

// IsBodyTooLarge reports whether err came from the body size limit.
func IsBodyTooLarge(err error) bool {
	var mbe *http.MaxBytesError
	return errors.As(err, &mbe)
}

// bodyLimit rejects requests whose declared length exceeds max with 413 and
// caps the bytes any handler can read at max.
func bodyLimit(maxBytes int64, rej *rejector) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength > maxBytes {
				w.Header().Set("Connection", "close")
				rej.reject(w, r, http.StatusRequestEntityTooLarge, "body_too_large", "request body too large")
				return
			}
			if r.Body != nil && r.Body != http.NoBody {
				r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// allowMethods permits only the listed methods (HEAD is implied by GET) and
// answers anything else with 405 and an Allow header.
func allowMethods(rej *rejector, methods ...string) middleware {
	allowed := make(map[string]bool, len(methods)+1)
	for _, m := range methods {
		allowed[m] = true
	}
	if allowed[http.MethodGet] {
		allowed[http.MethodHead] = true
	}
	list := make([]string, 0, len(allowed))
	for _, m := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"} {
		if allowed[m] {
			list = append(list, m)
		}
	}
	allowHeader := strings.Join(list, ", ")
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !allowed[r.Method] {
				w.Header().Set("Allow", allowHeader)
				rej.reject(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// rateLimit applies lim per client address and answers 429 with Retry-After.
func rateLimit(lim *Limiter, rej *rejector) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ok, wait := lim.Allow(ClientKey(r.RemoteAddr))
			if !ok {
				secs := max(int64((wait+time.Second-1)/time.Second), 1)
				w.Header().Set("Retry-After", strconv.FormatInt(secs, 10))
				rej.reject(w, r, http.StatusTooManyRequests, "rate_limited", "too many requests")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// requestHost extracts the lower-cased host from a Host header value: the
// port, IPv6 brackets and a trailing dot are removed.
func requestHost(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// hostAllowList answers 421 unless the Host header names one of allowed
// (already lower-cased, no ports). This stops DNS rebinding, where a hostile
// page makes a browser send requests with an attacker-chosen Host to this
// server's address. Liveness and readiness probes are exempt: they reveal
// only a status and orchestrators often probe by pod IP.
func hostAllowList(allowed []string, rej *rejector) middleware {
	set := make(map[string]struct{}, len(allowed))
	for _, h := range allowed {
		set[h] = struct{}{}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if p := r.URL.Path; p == "/healthz" || p == "/readyz" {
				next.ServeHTTP(w, r)
				return
			}
			if _, ok := set[requestHost(r.Host)]; !ok {
				rej.reject(w, r, http.StatusMisdirectedRequest, "host_not_allowed", "host not allowed")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// withTimeout bounds handler execution. A request that runs too long gets
// 503 with the same JSON error body as every other error, including its
// request_id and correlation_id. http.TimeoutHandler writes a fixed body
// chosen when it is built, so one is built per request, with that request's
// IDs in the body. The JSON content type is set up front because
// http.TimeoutHandler does not set one on its 503; a handler that finishes
// in time overrides it.
func withTimeout(d time.Duration) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			http.TimeoutHandler(next, d, timeoutBody(r)).ServeHTTP(w, r)
		})
	}
}

// timeoutBody renders the 503 body for a timed-out request. It is built from
// errorBody so it cannot drift from writeError.
func timeoutBody(r *http.Request) string {
	b, err := json.Marshal(errorBody{
		Error: "timeout", Message: "request timed out",
		RequestID: RequestIDFrom(r.Context()), CorrelationID: CorrelationIDFrom(r.Context()),
	})
	if err != nil { // cannot happen: errorBody holds only strings
		return `{"error":"timeout","message":"request timed out"}` + "\n"
	}
	return string(b) + "\n"
}

// chain applies middleware so the first listed is outermost.
func chain(h http.Handler, mws ...middleware) http.Handler {
	for _, mw := range slices.Backward(mws) {
		h = mw(h)
	}
	return h
}
