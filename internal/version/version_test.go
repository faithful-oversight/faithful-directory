// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package version

import (
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	oldV, oldC, oldD := Version, Commit, Date
	t.Cleanup(func() { Version, Commit, Date = oldV, oldC, oldD })

	Version, Commit, Date = "v1.2.3", "abc123", "2026-11-22T00:00:00Z"
	want := "v1.2.3 (commit abc123, built 2026-11-22T00:00:00Z)"
	if got := String(); got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}

func TestDefaultsMarkDevelopmentBuild(t *testing.T) {
	if !strings.Contains(String(), "(commit ") {
		t.Fatalf("String() = %q lacks commit", String())
	}
	if Version == "" || Commit == "" || Date == "" {
		t.Fatal("defaults must be non-empty")
	}
}
