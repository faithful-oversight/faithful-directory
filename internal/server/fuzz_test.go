// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/faithful-oversight/faithful-directory/internal/correlation"
)

// FuzzCorrelationID checks that correlation.ValidID agrees with the specified
// grammar ^FD-[0-9]{1,12}$ and that nothing it rejects reaches a response
// header.
func FuzzCorrelationID(f *testing.F) {
	for _, s := range []string{
		"", "FD-1", "FD-123456789012", "FD-1234567890123", "FD-1\r\nX-Evil: 1", "FD-1\n", "fd-1",
		"FD-١", "FD-1\x00", "FD-", "FD--1", strings.Repeat("FD-1", 100),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		want := len(s) >= 4 && len(s) <= 15 && strings.HasPrefix(s, "FD-")
		if want {
			for _, c := range s[3:] {
				if c < '0' || c > '9' {
					want = false
				}
			}
		}
		if got := correlation.ValidID(s); got != want {
			t.Fatalf("correlation.ValidID(%q) = %v, want %v", s, got, want)
		}

		var seen string
		h := chain(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen = CorrelationIDFrom(r.Context()) }),
			requestContext(newIDSource(strings.NewReader(strings.Repeat("\x09", 1<<12)))))
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
		r.Header["X-Correlation-Id"] = []string{s}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if !correlation.ValidID(seen) || !correlation.ValidID(w.Header().Get(HeaderCorrelationID)) {
			t.Fatalf("invalid ID propagated for input %q: ctx=%q header=%q", s, seen, w.Header().Get(HeaderCorrelationID))
		}
		for _, vs := range w.Header() {
			for _, v := range vs {
				if strings.ContainsAny(v, "\r\n") {
					t.Fatalf("CR/LF in response header for input %q", s)
				}
			}
		}
	})
}

// FuzzTraceparentHeader asserts that whatever a client sends, the stored
// traceparent is empty or a canonical 55-byte value.
func FuzzTraceparentHeader(f *testing.F) {
	f.Add("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	f.Add("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		var got string
		h := chain(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = TraceparentFrom(r.Context()) }),
			requestContext(newIDSource(strings.NewReader(strings.Repeat("\x09", 1<<12)))))
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
		r.Header["Traceparent"] = []string{s}
		h.ServeHTTP(httptest.NewRecorder(), r)
		if got != "" && (len(got) != 55 || !correlation.ValidTraceparent(got) || strings.ContainsAny(got, "\r\n \t")) {
			t.Fatalf("stored non-canonical traceparent %q for input %q", got, s)
		}
	})
}

// FuzzClientKey asserts the limiter key is never empty and never panics.
func FuzzClientKey(f *testing.F) {
	for _, s := range []string{"1.2.3.4:5", "[::1]:80", "", "x", "[fe80::1%eth0]:1", "[::ffff:1.2.3.4]:5"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if ClientKey(s) == "" {
			t.Fatalf("empty key for %q", s)
		}
	})
}
