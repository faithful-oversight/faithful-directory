// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import "errors"

// ErrShutdownTimeout is returned by Run and Serve when graceful shutdown did
// not finish before the configured deadline and connections were closed
// forcibly.
var ErrShutdownTimeout = errors.New("server: graceful shutdown timed out")
