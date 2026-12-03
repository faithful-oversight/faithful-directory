// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunDispatch(t *testing.T) {
	t.Parallel()
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb); code != exitUsage {
		t.Errorf("no args: exit %d", code)
	}
	if code := run([]string{"nonsense"}, &out, &errb); code != exitUsage {
		t.Errorf("unknown: exit %d", code)
	}
	if !strings.Contains(errb.String(), "unknown subcommand") {
		t.Errorf("stderr = %q", errb.String())
	}
	out.Reset()
	for _, h := range []string{"help", "-h", "--help", "-help"} {
		if code := run([]string{h}, &out, &errb); code != exitOK {
			t.Errorf("%s: exit %d", h, code)
		}
	}
	if !strings.Contains(out.String(), "usage: fdlint") {
		t.Errorf("stdout = %q", out.String())
	}
}

func TestEscapeAnnotation(t *testing.T) {
	t.Parallel()
	if got := escapeAnnotation("a%b\nc\rd"); got != "a%25b%0Ac%0Dd" {
		t.Errorf("escapeAnnotation = %q", got)
	}
}
