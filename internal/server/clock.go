// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import "time"

// defaultClock is the one place in this package that reads the wall clock.
// The rate limiter, the server and the certificate reloader default an
// unset injected clock to it; everything else takes the clock as a value, so
// tests supply their own. tools/fdlint-policy.txt lists only this file.
func defaultClock() time.Time { return time.Now() }

// Deadlines on contexts and the delivery grace use the real clock even when a
// test injects a fake one for cache expiry, because context deadlines cannot
// follow a fake clock. They live here, with the default clock, so the
// time-now rule has one place to allow.

// wallNow is the real time, for computing context deadlines.
func wallNow() time.Time { return time.Now() }

// newGraceTimer starts a real timer.
func newGraceTimer(d time.Duration) *time.Timer { return time.NewTimer(d) }
