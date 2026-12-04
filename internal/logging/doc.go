// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

// Package logging provides the only logger Faithful Directory code should
// use: a log/slog JSON logger whose handler redacts secrets before anything
// reaches the output.
//
// Redaction layers, applied to the message and to every attribute (including
// attributes added with With, nested groups, maps, slices and structs):
//
//  1. By key name, case-insensitively and ignoring separators: any key that
//     contains password, passwd, pwd, secret, token, authorization, cookie,
//     apikey, privatekey, clientsecret, unicodePwd, ms-Mcs-AdmPwd,
//     msLAPS-Password, msFVE-RecoveryPassword and similar has its value
//     replaced with "[REDACTED]". A group or WithGroup with such a name is
//     redacted wholesale.
//  2. By value pattern: Bearer tokens, JWTs, PEM blocks, URL user-info
//     passwords and key=value pairs with secret-like names are replaced even
//     under innocuous keys.
//  3. Request and response bodies are never logged: keys named body,
//     request_body, response_body or payload are replaced with "[OMITTED]",
//     and []byte values are logged only as their length.
//
// Redaction is defense in depth, not permission to log secrets. Callers must
// still avoid passing secrets to the logger. Known limit: a secret inside a
// []byte nested within a struct is serialized by encoding/json before
// redaction can recognize it.
package logging
