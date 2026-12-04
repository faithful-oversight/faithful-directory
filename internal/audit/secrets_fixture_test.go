// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"encoding/base64"
	"strings"
)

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

// fakeBasicPassword is the base64 of a made-up password, as in "temp password: <base64>".
func fakeBasicPassword() string { return base64.StdEncoding.EncodeToString([]byte("Winter" + "2026!")) }

// fakePEM is a made-up private key: header, one body line, footer. The marker
// lines are joined here so that no complete key is in the source.
func fakePEM() string {
	return fakePEMHeader() + "\n" + "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu" + "\n" + "-----END " + "RSA PRIVATE KEY-----"
}
