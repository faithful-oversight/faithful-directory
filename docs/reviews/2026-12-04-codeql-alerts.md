# CodeQL alerts on `main` (2026-12-04)

- Status: assessed by Claude 2026-12-04. Dismissals need Filip's approval; he dismisses them in GitHub, because Claude's token cannot write code scanning alerts.
- Source: the first CodeQL analysis of `main` at `866dab7`, after the repository went public. Four open alerts.

Each alert was checked against the code. None is an exploitable defect. Each is now backed by a test that would fail if the property CodeQL worries about stopped holding.

| Alert | Rule | Location | Assessment | Evidence |
|---|---|---|---|---|
| #1 (high) | `go/weak-sensitive-data-hashing` | `internal/audit/redact.go` (`limit`, `sha256.Sum256`) | False positive. The SHA-256 is an integrity digest of a non-secret value that was cut to `MaxValueBytes`, so a reader can check the stored prefix against the original. It is not password hashing. Secret attributes (the default set includes `unicodePwd` and `userPassword`) are dropped in `apply` before `limit` runs, and get only a keyed HMAC fingerprint. `truncateChanges` skips redacted changes. | `TestSecretValuesAreNeverDigested`; comment at the call. |
| #2 (medium) | `go/log-injection` | `internal/server/middleware.go` (access log) | False positive. Every logger is `internal/logging`, which wraps `slog.NewJSONHandler`. JSON escapes control characters, so a user agent or path holding a newline stays inside its own record and cannot start a forged one. | `TestAccessLogCannotBeForged` |
| #3 (medium) | `go/log-injection` | `internal/server/audit.go` (`LogAuditSink.Record`) | False positive, for the same reason. | `TestLogAuditSinkCannotBeForged` |
| #4 (medium) | `go/log-injection` | `internal/server/middleware.go` (`handlePanic`) | False positive, for the same reason. | `TestPanicLogCannotBeForged` |

The log-injection tests send a value with a newline followed by a forged JSON record, and require every output line to be one JSON object with no forged record.
