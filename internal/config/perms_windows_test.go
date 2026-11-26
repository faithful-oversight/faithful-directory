// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package config

import "testing"

func TestRound4WindowsVolumeRoots(t *testing.T) {
	for p, want := range map[string]bool{
		`C:\`: true, `C:\.`: true, `c:\\`: true, `C:\Windows\..`: true, `\\host\share`: true, `\\host\share\`: true,
		`C:\secrets`: false, `\\host\share\dir`: false,
	} {
		if got := isRootPath(p); got != want {
			t.Errorf("isRootPath(%q) = %v, want %v", p, got, want)
		}
	}
}
