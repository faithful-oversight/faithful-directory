// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faithful-oversight/faithful-directory/internal/correlation"
	"github.com/faithful-oversight/faithful-directory/internal/logging"
)

var okHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNoContent)
})

func testRejector(t *testing.T) (*rejector, *recSink, *syncBuffer) {
	t.Helper()
	clk := newClock()
	sink, logs := &recSink{}, &syncBuffer{}
	lg := logging.New(logging.Options{Writer: logs, Level: slog.LevelDebug})
	return &rejector{logger: lg, audit: sink, clock: clk.Now, throttle: newAuditThrottle(10, 50, clk.Now)}, sink, logs
}

func TestRequestContextGeneratesIDs(t *testing.T) {
	t.Parallel()
	ids := newIDSource(strings.NewReader(strings.Repeat("\x01", 1024)))
	var gotReq, gotCorr, gotTP string
	h := chain(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotReq, gotCorr, gotTP = RequestIDFrom(r.Context()), CorrelationIDFrom(r.Context()), TraceparentFrom(r.Context())
	}), requestContext(ids))

	w := serve(h, "GET", "/", map[string]string{HeaderRequestID: "client-chosen"}, nil)
	if gotReq == "client-chosen" || len(gotReq) != 32 {
		t.Errorf("request ID must be server generated, got %q", gotReq)
	}
	if !correlation.ValidID(gotCorr) || w.Header().Get(HeaderCorrelationID) != gotCorr {
		t.Errorf("correlation = %q, header = %q", gotCorr, w.Header().Get(HeaderCorrelationID))
	}
	if w.Header().Get(HeaderRequestID) != gotReq {
		t.Error("request ID header mismatch")
	}
	if gotTP != "" {
		t.Error("no traceparent expected")
	}
}

func TestRequestContextAcceptsValidInbound(t *testing.T) {
	t.Parallel()
	const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	var cid, gotTP string
	h := chain(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		cid, gotTP = CorrelationIDFrom(r.Context()), TraceparentFrom(r.Context())
	}), requestContext(newIDSource(strings.NewReader(strings.Repeat("x", 1024)))))
	w := serve(h, "GET", "/", map[string]string{HeaderCorrelationID: "FD-42", HeaderTraceparent: tp}, nil)
	if cid != "FD-42" || w.Header().Get(HeaderCorrelationID) != "FD-42" {
		t.Errorf("valid correlation ID not kept: %q", cid)
	}
	if gotTP != tp {
		t.Errorf("traceparent = %q", gotTP)
	}
}

func TestRequestContextRejectsInjection(t *testing.T) {
	t.Parallel()
	attacks := []string{
		"FD-1\r\nX-Evil: 1", "FD-1\nSet-Cookie: a=b", "FD-1\r\n\r\n<html>", "FD-1 ", "fd-1",
		"FD-9999999999999", "FD-1;drop", "../../etc/passwd", strings.Repeat("A", 10000),
	}
	for _, attack := range attacks {
		var cid string
		h := chain(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { cid = CorrelationIDFrom(r.Context()) }),
			requestContext(newIDSource(strings.NewReader(strings.Repeat("\x07", 4096)))))
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
		r.Header["X-Correlation-Id"] = []string{attack} // bypass Header.Set canonicalization checks
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if cid == attack || !correlation.ValidID(cid) {
			t.Errorf("attack %q produced correlation ID %q", attack, cid)
		}
		for k, vs := range w.Header() {
			for _, v := range vs {
				if strings.ContainsAny(v, "\r\n") || strings.EqualFold(k, "X-Evil") || strings.Contains(v, "Evil") {
					t.Errorf("attack %q leaked into response header %s: %q", attack, k, v)
				}
			}
		}
	}
}

func TestRequestContextRejectsDuplicateAndBadHeaders(t *testing.T) {
	t.Parallel()
	var cid, tp string
	h := chain(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		cid, tp = CorrelationIDFrom(r.Context()), TraceparentFrom(r.Context())
	}), requestContext(newIDSource(strings.NewReader(strings.Repeat("\x05", 4096)))))
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
	r.Header.Add("X-Correlation-ID", "FD-1")
	r.Header.Add("X-Correlation-ID", "FD-2")
	r.Header.Add("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	r.Header.Add("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if cid == "FD-1" || cid == "FD-2" || !correlation.ValidID(cid) {
		t.Errorf("ambiguous duplicate correlation header accepted: %q", cid)
	}
	if tp != "" {
		t.Errorf("duplicate traceparent accepted: %q", tp)
	}
	var tp2 string
	h2 := chain(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { tp2 = TraceparentFrom(r.Context()) }),
		requestContext(newIDSource(strings.NewReader(strings.Repeat("\x05", 4096)))))
	serve(h2, "GET", "/", map[string]string{HeaderTraceparent: "garbage"}, nil)
	if tp2 != "" {
		t.Errorf("invalid traceparent propagated: %q", tp2)
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("entropy unavailable") }

func TestIDFallbackWhenEntropyFails(t *testing.T) {
	t.Parallel()
	ids := newIDSource(failReader{})
	a, b := ids.requestID(), ids.requestID()
	if a == b || !strings.HasPrefix(a, "fallback-") {
		t.Errorf("fallback IDs: %q %q", a, b)
	}
	if c := ids.correlationID(); !correlation.ValidID(c) {
		t.Errorf("fallback correlation ID invalid: %q", c)
	}
}

func TestCorrelationIDAlwaysValid(t *testing.T) {
	t.Parallel()
	ids := newIDSource(strings.NewReader(strings.Repeat("\xff", 8*50)))
	for range 50 {
		if c := ids.correlationID(); !correlation.ValidID(c) {
			t.Fatalf("generated invalid ID %q", c)
		}
	}
}

func TestContextAccessorsEmpty(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	if RequestIDFrom(ctx) != "" || CorrelationIDFrom(ctx) != "" || TraceparentFrom(ctx) != "" {
		t.Error("empty context must yield empty IDs")
	}
}

func TestSecurityHeaders(t *testing.T) {
	t.Parallel()
	h := chain(okHandler, securityHeaders())
	w := serve(h, "GET", "/", nil, nil)
	want := map[string]string{
		"Content-Security-Policy":      "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
		"X-Content-Type-Options":       "nosniff",
		"Referrer-Policy":              "no-referrer",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cache-Control":                "no-store",
		"X-Frame-Options":              "DENY",
	}
	for k, v := range want {
		if got := w.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	pp := w.Header().Get("Permissions-Policy")
	for _, f := range []string{"camera=()", "microphone=()", "geolocation=()", "payment=()"} {
		if !strings.Contains(pp, f) {
			t.Errorf("Permissions-Policy %q lacks %s", pp, f)
		}
	}
	if w.Header().Get("Strict-Transport-Security") != "" {
		t.Error("HSTS must not be sent over plain HTTP")
	}

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
	r.TLS = &tls.ConnectionState{}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	hsts := w.Header().Get("Strict-Transport-Security")
	if !strings.HasPrefix(hsts, "max-age=") || !strings.Contains(hsts, "includeSubDomains") {
		t.Errorf("HSTS over TLS = %q", hsts)
	}
}

func TestBodyLimit(t *testing.T) {
	t.Parallel()
	rej, sink, _ := testRejector(t)
	var readErr error
	var n int
	h := chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		n, readErr = len(b), err
		if err != nil {
			if IsBodyTooLarge(err) {
				writeError(w, r, http.StatusRequestEntityTooLarge, "body_too_large", "request body too large")
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}), bodyLimit(10, rej))

	// within limit
	if w := serve(h, http.MethodPost, "/", nil, strings.NewReader("0123456789")); w.Code != http.StatusNoContent || n != 10 {
		t.Errorf("exact limit: code %d n %d", w.Code, n)
	}
	// declared length too large: rejected before the handler reads anything
	n, readErr = -1, nil
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(strings.Repeat("a", 11)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusRequestEntityTooLarge || n != -1 {
		t.Errorf("declared oversize: code %d, handler ran=%v", w.Code, n != -1)
	}
	if w.Header().Get("Connection") != "close" {
		t.Error("oversize rejection should close the connection")
	}
	if got := decodeJSON(t, w)["error"]; got != "body_too_large" {
		t.Errorf("error = %v", got)
	}
	// undeclared length (chunked) hits the reader limit
	r = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", io.NopCloser(strings.NewReader(strings.Repeat("a", 100))))
	r.ContentLength = -1
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !IsBodyTooLarge(readErr) || w.Code != http.StatusRequestEntityTooLarge || n > 10 {
		t.Errorf("chunked oversize: err=%v code=%d n=%d", readErr, w.Code, n)
	}
	// no body
	if w := serve(h, "GET", "/", nil, nil); w.Code != http.StatusNoContent {
		t.Errorf("GET code %d", w.Code)
	}
	if ev := sink.byAction(ActionRequestRejected); len(ev) != 1 || ev[0].StatusCode != "body_too_large" || ev[0].Status != StatusDenied {
		t.Errorf("audit = %+v", ev)
	}
	if IsBodyTooLarge(errors.New("other")) || IsBodyTooLarge(nil) {
		t.Error("IsBodyTooLarge false positive")
	}
}

func TestAllowMethods(t *testing.T) {
	t.Parallel()
	rej, sink, _ := testRejector(t)
	get := chain(okHandler, allowMethods(rej, http.MethodGet))
	for _, m := range []string{"GET", "HEAD"} {
		if w := serve(get, m, "/", nil, nil); w.Code != http.StatusNoContent {
			t.Errorf("%s code %d", m, w.Code)
		}
	}
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT", "FOO"} {
		w := serve(get, m, "/x", nil, nil)
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s code %d, want 405", m, w.Code)
		}
		if got := w.Header().Get("Allow"); got != "GET, HEAD" {
			t.Errorf("%s Allow = %q", m, got)
		}
	}
	post := chain(okHandler, allowMethods(rej, http.MethodPost))
	if w := serve(post, "GET", "/", nil, nil); w.Code != 405 || w.Header().Get("Allow") != "POST" {
		t.Errorf("POST-only route: code %d allow %q", w.Code, w.Header().Get("Allow"))
	}
	if ev := sink.byAction(ActionRequestRejected); len(ev) == 0 || ev[0].StatusCode != "method_not_allowed" || ev[0].Path != "/x" {
		t.Errorf("audit = %+v", ev)
	}
}

func TestRateLimitMiddleware(t *testing.T) {
	t.Parallel()
	rej, sink, _ := testRejector(t)
	clk := newClock()
	lim := NewLimiter(1, 2, 100, time.Minute, clk.Now)
	h := chain(okHandler, rateLimit(lim, rej))
	for i := range 2 {
		if w := serve(h, "GET", "/", nil, nil); w.Code != http.StatusNoContent {
			t.Fatalf("request %d: %d", i, w.Code)
		}
	}
	w := serve(h, "GET", "/", nil, nil)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("code %d, want 429", w.Code)
	}
	if ra, err := strconv.Atoi(w.Header().Get("Retry-After")); err != nil || ra < 1 {
		t.Errorf("Retry-After = %q", w.Header().Get("Retry-After"))
	}
	// A different client is unaffected.
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
	r.RemoteAddr = "198.51.100.7:1000"
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r)
	if w2.Code != http.StatusNoContent {
		t.Errorf("other client code %d", w2.Code)
	}
	// X-Forwarded-For must not change the client identity.
	w3 := serve(h, "GET", "/", map[string]string{"X-Forwarded-For": "203.0.113.9"}, nil)
	if w3.Code != http.StatusTooManyRequests {
		t.Errorf("X-Forwarded-For bypassed the limiter: %d", w3.Code)
	}
	clk.Advance(2 * time.Second)
	if w := serve(h, "GET", "/", nil, nil); w.Code != http.StatusNoContent {
		t.Errorf("after refill code %d", w.Code)
	}
	if ev := sink.byAction(ActionRequestRejected); len(ev) == 0 || ev[0].StatusCode != "rate_limited" {
		t.Errorf("audit = %+v", ev)
	}
}

func TestRateLimitRetryAfterFloorsAtOneSecond(t *testing.T) {
	t.Parallel()
	rej, _, _ := testRejector(t)
	clk := newClock()
	lim := NewLimiter(1000, 1, 100, time.Minute, clk.Now)
	h := chain(okHandler, rateLimit(lim, rej))
	serve(h, "GET", "/", nil, nil)
	w := serve(h, "GET", "/", nil, nil)
	if w.Code != 429 || w.Header().Get("Retry-After") != "1" {
		t.Errorf("code %d Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
}

func TestWithTimeout(t *testing.T) {
	t.Parallel()
	slow := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	})
	w := serve(chain(slow, withTimeout(20*time.Millisecond)), "GET", "/", nil, nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("code %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("content type %q", ct)
	}
	if decodeJSON(t, w)["error"] != "timeout" {
		t.Errorf("body %q", w.Body.String())
	}
	fast := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "hi")
	})
	w = serve(chain(fast, withTimeout(time.Second)), "GET", "/", nil, nil)
	if w.Code != 200 || w.Header().Get("Content-Type") != "text/plain" || w.Body.String() != "hi" {
		t.Errorf("fast path: %d %q %q", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}
}

func TestChainOrder(t *testing.T) {
	t.Parallel()
	var order []string
	mk := func(name string) middleware {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				order = append(order, name)
				next.ServeHTTP(w, r)
			})
		}
	}
	serve(chain(okHandler, mk("a"), mk("b"), mk("c")), "GET", "/", nil, nil)
	if strings.Join(order, "") != "abc" {
		t.Errorf("order = %v", order)
	}
}

func TestRecoverer(t *testing.T) {
	t.Parallel()
	rej, sink, logs := testRejector(t)
	lg := rej.logger
	boom := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("kaboom password=hunter2secret")
	})
	h := chain(boom, requestContext(newIDSource(strings.NewReader(strings.Repeat("\x03", 1024)))), recoverer(lg, rej))
	w := serve(h, "GET", "/p", nil, nil)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("code %d", w.Code)
	}
	body := w.Body.String()
	for _, leak := range []string{"kaboom", "hunter2secret", "goroutine", ".go:", "runtime"} {
		if strings.Contains(body, leak) {
			t.Errorf("client response leaks %q: %s", leak, body)
		}
	}
	if m := decodeJSON(t, w); m["error"] != "internal_error" || m["request_id"] == "" {
		t.Errorf("body = %v", m)
	}
	out := logs.String()
	if !strings.Contains(out, "panic recovered") || !strings.Contains(out, "kaboom") || !strings.Contains(out, "stack") {
		t.Errorf("panic not logged with stack: %s", out)
	}
	if strings.Contains(out, "hunter2secret") {
		t.Error("log leaked secret from panic value")
	}
	if ev := sink.byAction(ActionPanic); len(ev) != 1 || ev[0].Status != StatusFailure {
		t.Errorf("audit = %+v", ev)
	}
}

func TestRecovererAfterPartialWrite(t *testing.T) {
	t.Parallel()
	rej, _, _ := testRejector(t)
	h := chain(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		panic("late")
	}), recoverer(rej.logger, rej))
	w := serve(h, "GET", "/", nil, nil)
	if w.Code != http.StatusAccepted || strings.Contains(w.Body.String(), "internal_error") {
		t.Errorf("must not overwrite started response: %d %q", w.Code, w.Body.String())
	}
}

func TestRecovererRepanicsAbortHandler(t *testing.T) {
	t.Parallel()
	rej, _, _ := testRejector(t)
	h := chain(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }), recoverer(rej.logger, rej))
	defer func() {
		if r := recover(); r != http.ErrAbortHandler { //nolint:errorlint // identity comparison, as net/http
			t.Errorf("recovered %v, want ErrAbortHandler", r)
		}
	}()
	serve(h, "GET", "/", nil, nil)
	t.Error("expected panic")
}

func TestAccessLog(t *testing.T) {
	t.Parallel()
	clk := newClock()
	logs := &syncBuffer{}
	lg := logging.New(logging.Options{Writer: logs, Level: slog.LevelDebug})
	h := chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
		} // handler reads the body but must never log it
		clk.Advance(1500 * time.Microsecond)
		w.WriteHeader(http.StatusTeapot)
		fmt.Fprint(w, "short")
	}), requestContext(newIDSource(strings.NewReader(strings.Repeat("\x02", 1024)))), accessLog(lg, clk.Now))

	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/login?access_token=SECRETTOKEN&code=abc&user=bob", strings.NewReader("password=BODYSECRET"))
	r.Header.Set("User-Agent", "agent/1.0")
	r.Header.Set("Authorization", "Bearer HEADERSECRET")
	r.Header.Set("Cookie", "sid=COOKIESECRET")
	r.Header.Set(HeaderTraceparent, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	r.RemoteAddr = "192.0.2.1:5555"
	h.ServeHTTP(httptest.NewRecorder(), r)

	out := logs.String()
	for _, leak := range []string{"SECRETTOKEN", "BODYSECRET", "HEADERSECRET", "COOKIESECRET", "abc"} {
		if strings.Contains(out, leak) {
			t.Errorf("access log leaked %q: %s", leak, out)
		}
	}
	for _, want := range []string{
		`"method":"POST"`, `"path":"/login"`, `"status":418`, `"bytes":5`, `"remote_ip":"192.0.2.1"`,
		`"user_agent":"agent/1.0"`, `"level":"WARN"`, `"duration_ms":1.5`, `user=bob`, `"traceparent":"00-4bf9`,
		`"correlation_id":"FD-`, `"tls":false`, `"query":"access_token=[REDACTED]&code=[REDACTED]&user=bob"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("access log lacks %s: %s", want, out)
		}
	}
}

func TestAccessLogLevels(t *testing.T) {
	t.Parallel()
	cases := []struct {
		path   string
		status int
		level  string
	}{
		{"/x", 200, "INFO"}, {"/x", 302, "INFO"}, {"/x", 404, "WARN"}, {"/x", 500, "ERROR"},
		{"/healthz", 200, "DEBUG"}, {"/readyz", 503, "DEBUG"},
	}
	for _, tc := range cases {
		logs := &syncBuffer{}
		lg := logging.New(logging.Options{Writer: logs, Level: slog.LevelDebug})
		h := chain(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(tc.status) }),
			accessLog(lg, time.Now))
		serve(h, "GET", tc.path, nil, nil)
		if !strings.Contains(logs.String(), `"level":"`+tc.level+`"`) {
			t.Errorf("%s %d: want level %s, got %s", tc.path, tc.status, tc.level, logs.String())
		}
	}
}

func TestAccessLogTruncatesAndRecordsTLS(t *testing.T) {
	t.Parallel()
	logs := &syncBuffer{}
	lg := logging.New(logging.Options{Writer: logs})
	h := chain(okHandler, accessLog(lg, time.Now))
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/"+strings.Repeat("a", 5000), http.NoBody)
	r.Header.Set("User-Agent", strings.Repeat("u", 1000))
	r.TLS = &tls.ConnectionState{}
	h.ServeHTTP(httptest.NewRecorder(), r)
	if strings.Count(logs.String(), "a") > 2100 || strings.Count(logs.String(), "u") > 400 || !strings.Contains(logs.String(), `"tls":true`) {
		t.Errorf("not truncated or tls missing: %d bytes", len(logs.String()))
	}
}

func TestAccessLogRecordsPanickingAbort(t *testing.T) {
	t.Parallel()
	logs := &syncBuffer{}
	lg := logging.New(logging.Options{Writer: logs})
	h := chain(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }), accessLog(lg, time.Now))
	func() {
		defer func() {
			if r := recover(); r != http.ErrAbortHandler { //nolint:errorlint // identity comparison, as net/http
				t.Errorf("recovered %v", r)
			}
		}()
		serve(h, "GET", "/abort", nil, nil)
	}()
	if !strings.Contains(logs.String(), "/abort") {
		t.Error("aborted request not logged")
	}
}

type flushRecorder struct {
	*httptest.ResponseRecorder
	flushed bool
}

func (f *flushRecorder) Flush() { f.flushed = true }

func TestStatusWriterUnwrapAndImplicitStatus(t *testing.T) {
	t.Parallel()
	rec := &flushRecorder{ResponseRecorder: httptest.NewRecorder()}
	sw := &statusWriter{ResponseWriter: rec}
	if sw.Unwrap() != http.ResponseWriter(rec) {
		t.Error("Unwrap must expose the underlying writer")
	}
	if err := http.NewResponseController(sw).Flush(); err != nil || !rec.flushed {
		t.Errorf("flush through ResponseController: %v flushed=%v", err, rec.flushed)
	}
	fmt.Fprint(sw, "abc")
	sw.WriteHeader(http.StatusInternalServerError) // too late; first status wins in our record
	if sw.status != 200 || sw.bytes != 3 {
		t.Errorf("status %d bytes %d", sw.status, sw.bytes)
	}
}

func TestAuditThrottle(t *testing.T) {
	t.Parallel()
	clk := newClock()
	th := newAuditThrottle(1, 2, clk.Now)
	for i := range 2 {
		if ok, n := th.allow(); !ok || n != 0 {
			t.Fatalf("burst %d: %v %d", i, ok, n)
		}
	}
	for range 3 {
		if ok, _ := th.allow(); ok {
			t.Fatal("should be throttled")
		}
	}
	clk.Advance(time.Second)
	if ok, n := th.allow(); !ok || n != 3 {
		t.Errorf("after refill: ok=%v suppressed=%d, want 3", ok, n)
	}
}

func TestRejectorThrottlesAndReportsSuppressed(t *testing.T) {
	t.Parallel()
	clk := newClock()
	sink, logs := &recSink{}, &syncBuffer{}
	rej := &rejector{
		logger: logging.New(logging.Options{Writer: logs}), audit: sink, clock: clk.Now,
		throttle: newAuditThrottle(1, 1, clk.Now),
	}
	h := chain(okHandler, allowMethods(rej, http.MethodGet))
	for range 5 {
		if w := serve(h, http.MethodPost, "/", nil, nil); w.Code != 405 {
			t.Fatalf("code %d", w.Code) // responses are never throttled
		}
	}
	if sink.count() != 1 {
		t.Fatalf("events = %d, want 1 while throttled", sink.count())
	}
	clk.Advance(2 * time.Second)
	serve(h, http.MethodPost, "/", nil, nil)
	ev := sink.byAction(ActionRequestRejected)
	if len(ev) != 2 || ev[1].Attrs["suppressed_events"] != "4" {
		t.Errorf("events = %+v", ev)
	}
	if ev[0].Time.IsZero() {
		t.Error("event time not set")
	}
}

func TestRejectorLogsSinkFailure(t *testing.T) {
	t.Parallel()
	rej, sink, logs := testRejector(t)
	sink.err = errors.New("ledger down")
	h := chain(okHandler, allowMethods(rej, http.MethodGet))
	if w := serve(h, http.MethodPost, "/", nil, nil); w.Code != 405 {
		t.Errorf("rejection must still be served: %d", w.Code)
	}
	if !strings.Contains(logs.String(), "audit sink failed") || !strings.Contains(logs.String(), "ledger down") {
		t.Errorf("sink failure not logged: %s", logs.String())
	}
}

func TestAuditSinks(t *testing.T) {
	t.Parallel()
	if err := (NopAuditSink{}).Record(t.Context(), AuditEvent{}); err != nil {
		t.Error(err)
	}
	logs := &syncBuffer{}
	s := LogAuditSink{Logger: logging.New(logging.Options{Writer: logs})}
	err := s.Record(t.Context(), AuditEvent{
		Action: "x.y", Status: StatusDenied, Traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		Attrs: map[string]string{"k": "v", "password": "planted"},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := logs.String()
	if !strings.Contains(out, `"action":"x.y"`) || !strings.Contains(out, "attr_k") || !strings.Contains(out, "traceparent") {
		t.Errorf("log sink output: %s", out)
	}
	if strings.Contains(out, "planted") {
		t.Errorf("log sink leaked secret: %s", out)
	}
}

func TestWriteErrorHasNoInternals(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
	writeError(w, r, 418, "teapot", "short and stout")
	if w.Header().Get("Content-Type") != "application/json" || w.Code != 418 {
		t.Errorf("code %d type %q", w.Code, w.Header().Get("Content-Type"))
	}
	m := decodeJSON(t, w)
	if m["error"] != "teapot" || m["message"] != "short and stout" {
		t.Errorf("body = %v", m)
	}
}

func TestRemoteIP(t *testing.T) {
	t.Parallel()
	if remoteIP("1.2.3.4:5") != "1.2.3.4" || remoteIP("[::1]:5") != "::1" || remoteIP("noport") != "noport" {
		t.Error("remoteIP")
	}
	if truncate("abcdef", 3) != "abc" || truncate("ab", 3) != "ab" {
		t.Error("truncate")
	}
}

func TestTraceparentForwardedInCanonicalFormOnly(t *testing.T) {
	t.Parallel()
	const base = "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	var got string
	h := chain(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = TraceparentFrom(r.Context()) }),
		requestContext(newIDSource(strings.NewReader(strings.Repeat("\x05", 4096)))))
	serve(h, "GET", "/", map[string]string{HeaderTraceparent: base + "-vendor-extension"}, nil)
	if got != base {
		t.Errorf("stored %q, want canonical %q", got, base)
	}
}

// G-FE-44: a timed-out request gets the same error shape as every other
// error, with both IDs, so a client always has an ID to quote. The chain is the
// one buildHandler uses for /api/v1: requestContext outermost, then the
// timeout around a handler that outlives it.
func TestAPITimeoutCarriesRequestAndCorrelationIDs(t *testing.T) {
	t.Parallel()
	slow := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	ids := newIDSource(strings.NewReader(strings.Repeat("0123456789abcdef", 64)))
	h := chain(slow, requestContext(ids), withTimeout(30*time.Millisecond))
	w := serve(h, "GET", "/api/v1/users", map[string]string{"X-Correlation-ID": "FD-4242"}, nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("code %d, want 503", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("content type %q", ct)
	}
	var got errorBody
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("body %q: %v", w.Body.String(), err)
	}
	if got.Error != "timeout" || got.Message != "request timed out" {
		t.Errorf("body = %+v", got)
	}
	if got.RequestID == "" || got.RequestID != w.Header().Get(HeaderRequestID) {
		t.Errorf("request_id %q, header %q", got.RequestID, w.Header().Get(HeaderRequestID))
	}
	if got.CorrelationID != "FD-4242" || got.CorrelationID != w.Header().Get(HeaderCorrelationID) {
		t.Errorf("correlation_id %q, header %q", got.CorrelationID, w.Header().Get(HeaderCorrelationID))
	}
	// It is the shape writeError produces for every other error.
	ref := serve(chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, http.StatusServiceUnavailable, "timeout", "request timed out")
	}), requestContext(newIDSource(strings.NewReader(strings.Repeat("0123456789abcdef", 64))))),
		"GET", "/api/v1/users", map[string]string{"X-Correlation-ID": "FD-4242"}, nil)
	if ref.Body.String() != w.Body.String() {
		t.Errorf("timeout body %q differs from writeError body %q", w.Body.String(), ref.Body.String())
	}
}
