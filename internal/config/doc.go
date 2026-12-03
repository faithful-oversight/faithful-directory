// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

// Package config loads, overrides and validates Faithful Directory server
// configuration.
//
// Format: a single JSON document, decoded strictly (unknown fields and
// duplicate keys are errors, trailing data is an error), then overridden by
// FD_-prefixed environment variables, then validated. All validation problems
// are reported together.
//
// Security invariants:
//
//   - Secure by default: TLS only, listening on 127.0.0.1:8443, TLS 1.2
//     minimum. Plain HTTP requires server.dev_mode=true, only on a loopback
//     address, and produces a loud warning.
//   - Secrets are never accepted inline, in the file or in the environment.
//   - Symlinked secret, key and configuration files are refused unless the
//     operator lists the directories they may resolve into in
//     secrets.trusted_dirs (and FD_SECRETS_TRUSTED_DIRS for the configuration
//     file itself). Kubernetes secret and ConfigMap volumes link every file
//     through "..data", so set ["/var/run/secrets", "/etc/faithful-directory"]
//     (the directories the volumes are mounted under). The link is resolved once
//     and the target must pass the same checks as a regular path.
//     A key that looks like a secret (password, token, secret, api key,
//     private key) with a scalar value is rejected unless its name ends in
//     _file; such values are paths. Secret files and the TLS private key must
//     not be readable by group or others (Unix; Windows ACLs are not
//     inspected).
//   - Audit must be durable. The binary refuses to start with a sink that
//     only logs unless audit.allow_non_durable is true (FD_AUDIT_ALLOW_NON_DURABLE,
//     or --dev-allow-log-audit on the command line). The default is false.
//     The audit ledger is not yet wired into the binary (Phase 1), so until
//     then every real run needs this setting, and it produces a loud warning
//     and shows in --check-config output. Never set it in production.
//   - Every delivery of a server audit event is bounded by audit.record_timeout
//     (FD_AUDIT_RECORD_TIMEOUT, default 5s, range 100ms to 1m). A sink that does
//     not answer in time fails the delivery: startup refuses to run, shutdown
//     reports the failure, and a TLS handshake is never held up by it.
//   - Redacted returns a copy that is safe to print.
//
// Errors wrap ErrMalformed (unreadable or unparsable input) or ErrInvalid
// (parsed but unsafe or out of range) so callers can map them to exit codes.
package config
