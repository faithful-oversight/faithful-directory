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
//     A key that looks like a secret (password, token, secret, api key,
//     private key) with a scalar value is rejected unless its name ends in
//     _file; such values are paths. Secret files and the TLS private key must
//     not be readable by group or others (Unix; Windows ACLs are not
//     inspected).
//   - Redacted returns a copy that is safe to print.
//
// Errors wrap ErrMalformed (unreadable or unparsable input) or ErrInvalid
// (parsed but unsafe or out of range) so callers can map them to exit codes.
package config
