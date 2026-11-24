// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import "time"

// defaultClock is the one place in this package that reads the wall clock.
// The rate limiter, the server and the certificate reloader default an
// unset injected clock to it; everything else takes the clock as a value, so
// tests supply their own. tools/fdlint-policy.txt lists only this file.
func defaultClock() time.Time { return time.Now() }
