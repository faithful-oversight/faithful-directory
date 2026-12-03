// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

// Package correlation defines the one shared rule for correlation IDs and
// W3C traceparent values, so the HTTP edge and the audit validator always
// agree. A value the server accepts is always one the audit log accepts.
//
// Correlation IDs have the form "FD-" followed by 1 to 12 ASCII digits.
// Traceparent values follow W3C Trace Context: version 00 must be exactly 55
// characters; a later version may carry a "-"-prefixed tail of visible,
// non-space ASCII. Version ff, all-zero trace IDs and all-zero parent IDs are
// invalid. Only the validated 55-character prefix is ever stored or
// forwarded (see Canonical).
package correlation
