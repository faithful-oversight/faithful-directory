// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"testing"
)

// FuzzConfigDecode asserts that Decode never panics and keeps its contract:
// a non-nil config exactly when there is no error.
func FuzzConfigDecode(f *testing.F) {
	seeds := []string{
		"", "{}", "[]", "null", `{"server":{"dev_mode":true}}`,
		`{"server":{"listen":"127.0.0.1:8443","read_timeout":"30s"}}`,
		`{"password":"x"}`, `{"a":{"b":{"c":[1,2,{"token":"t"}]}}}`,
		`{"server":{"dev_mode":true,"read_timeout":30}}`, `{"node_id":"a","node_id":"b"}`,
		`{"tls":{"cert_file":"/nonexistent","key_file":"\x00"}}`,
		"{\"server\":{\"listen\":\"\xff\xfe\"}}", `{"rate_limit":{"requests_per_second":1e999}}`,
	}
	for _, s := range seeds {
		f.Add([]byte(s), "FD_LOGGING_LEVEL=debug")
	}
	f.Fuzz(func(t *testing.T, data []byte, env string) {
		cfg, err := Decode(bytes.NewReader(data), []string{env})
		if (cfg == nil) == (err == nil) {
			t.Fatalf("contract violated: cfg=%v err=%v", cfg, err)
		}
		if cfg != nil {
			_ = cfg.Redacted()
			_ = cfg.Warnings()
		}
	})
}
