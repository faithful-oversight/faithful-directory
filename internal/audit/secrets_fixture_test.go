// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import "strings"

// The fixtures below are synthetic, and are assembled at run time so that no
// secret-shaped literal appears in the source for scanners to flag.

func fakeJWT() string {
	return "eyJ" + "hbGciOiJub25lIn0" + "." + "eyJ" + "zdWIiOiJ0ZXN0LXVzZXIifQ" + "." + "c2lnbmF0dXJlLXBsYWNlaG9sZGVy"
}

func fakeAWSKey() string { return "AK" + "IA" + strings.Repeat("Q", 16) }

func fakePEMHeader() string { return "-----BEGIN " + "RSA PRIVATE KEY-----" }

func fakeBearer() string { return "Bearer " + strings.Repeat("a1B2", 8) }

func fakeGitHubToken() string { return "gh" + "p_" + strings.Repeat("Z9", 20) }

func fakeSlackToken() string { return "xo" + "xb-" + "1234567890-abcdefghij" }

func fakePassword() string { return "Winter" + "2026" + "!x" }

func fakeAWSSecret() string {
	return "aws_secret_access_key=" + strings.Repeat("wJalrXUtnFEMI", 3) + "abcdefg1"
}
