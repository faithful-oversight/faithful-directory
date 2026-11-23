// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/faithful-oversight/faithful-directory/internal/version"
)

func TestRunVersion(t *testing.T) {
	t.Parallel()
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if want := "fdirctl " + version.String(); strings.TrimSpace(out.String()) != want {
		t.Errorf("got %q, want %q", out.String(), want)
	}
}

func TestRunUsageError(t *testing.T) {
	t.Parallel()
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb); code != 64 {
		t.Fatalf("exit %d, want 64", code)
	}
	if !strings.Contains(errb.String(), "Usage") {
		t.Errorf("no usage text: %q", errb.String())
	}
}
