// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import "errors"

// ErrShutdownTimeout is returned by Run and Serve when graceful shutdown did
// not finish before the configured deadline and connections were closed
// forcibly.
var ErrShutdownTimeout = errors.New("server: graceful shutdown timed out")

// ErrStopNotRecorded is returned by Run and Serve (wrapped, and joined with
// any other shutdown error) when the server stopped but the audit sink did
// not record the stop event in time. The server did stop; the audit trail
// has no record of it.
var ErrStopNotRecorded = errors.New("server: stop event was not recorded")
