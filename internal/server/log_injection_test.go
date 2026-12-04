// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/faithful-oversight/faithful-directory/internal/logging"
)

// forged is a value that would start a second, fake record if a log line
// were written as plain text.
const forged = "x\n{\"level\":\"ERROR\",\"msg\":\"forged\"}\r\n"

// assertNoForgedRecord checks that every line in logs is one JSON object and
// that no record carries the forged message: the JSON handler escapes control
// characters, so a request value cannot end a record or start another one.
// This is the evidence for dismissing CodeQL go/log-injection alerts #2, #3
// and #4 (middleware.go access log and panic log, audit.go LogAuditSink).
func assertNoForgedRecord(t *testing.T, logs string) {
	t.Helper()
	if logs == "" {
		t.Fatal("nothing was logged")
	}
	for line := range strings.SplitSeq(strings.TrimRight(logs, "\n"), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line is not one JSON record: %q: %v", line, err)
		}
		if rec["msg"] == "forged" {
			t.Fatalf("a request value forged a log record: %q", line)
		}
	}
}

func TestAccessLogCannotBeForged(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	serve(f.srv.Handler(), "GET", "/healthz?q=%0a%7B%22msg%22%3A%22forged%22%7D", map[string]string{"User-Agent": forged}, nil)
	assertNoForgedRecord(t, f.logs.String())
	if !strings.Contains(f.logs.String(), `\n{\"level\":\"ERROR\"`) {
		t.Errorf("the user agent should appear escaped inside its own record: %s", f.logs.String())
	}
}

func TestPanicLogCannotBeForged(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	r := httptest.NewRequestWithContext(context.Background(), "GET", "/x%0a%7B%22msg%22%3A%22forged%22%7D", http.NoBody)
	logger := logging.New(logging.Options{Writer: f.logs, Level: slog.LevelDebug})
	handlePanic(logger, f.srv.rej, &statusWriter{ResponseWriter: httptest.NewRecorder()}, r, forged)
	assertNoForgedRecord(t, f.logs.String())
}

func TestLogAuditSinkCannotBeForged(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	s := LogAuditSink{Logger: logging.New(logging.Options{Writer: &buf, Level: slog.LevelDebug})}
	e := AuditEvent{Action: ActionAuthFailure, Status: StatusDenied, Detail: forged, Path: "/" + forged,
		Attrs: map[string]string{"k" + forged: forged}}
	if err := s.Record(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	assertNoForgedRecord(t, buf.String())
}
