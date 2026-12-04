// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

const (
	mitText = "MIT License\n\nCopyright (c) 2020 X\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\nof this software..."
	apache  = "                                 Apache License\n                           Version 2.0, January 2004\n"
	bsd3    = "Redistribution and use in source and binary forms, with or without modification, are permitted provided that:\n* Neither the name of the copyright holder nor the names of its contributors may be used"
	bsd2    = "Redistribution and use in source and binary forms, with or without\nmodification, are permitted provided that the following conditions are met:"
	bsd4    = "Redistribution and use in source and binary forms ... All advertising materials mentioning features"
	isc     = "Permission to use, copy, modify, and/or distribute this software for any purpose\nwith or without fee is hereby granted"
	mpl     = "Mozilla Public License Version 2.0\n==================================="
	gpl     = "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007"
	agpl    = "GNU AFFERO GENERAL PUBLIC LICENSE Version 3"
	lgpl    = "GNU Lesser General Public License"
	unlic   = "This is free and unencumbered software released into the public domain."
)

func TestClassify(t *testing.T) {
	t.Parallel()
	for want, text := range map[string]string{
		"MIT": mitText, "Apache-2.0": apache, "BSD-3-Clause": bsd3, "BSD-2-Clause": bsd2,
		"BSD-4-Clause": bsd4, "ISC": isc, "MPL-2.0": mpl, "GPL": gpl, "AGPL": agpl, "LGPL": lgpl,
		"Unlicense": unlic, "SSPL": "Server Side Public License", "BUSL": "Business Source License 1.1",
		"UNKNOWN": "do whatever",
	} {
		if got := Classify(text); got != want {
			t.Errorf("Classify(%q...) = %s, want %s", text[:10], got, want)
		}
	}
	if got := Classify("GNU Library General Public License"); got != "LGPL" {
		t.Errorf("library GPL = %s", got)
	}
	if got := Classify("Mozilla Public License, Version 2.0"); got != "MPL-2.0" {
		t.Errorf("MPL with comma = %s", got)
	}
	if got := Classify("Permission to use, copy, modify, and distribute this software for any purpose with or without fee is hereby granted"); got != "ISC" {
		t.Errorf("ISC variant = %s", got)
	}
}

func TestIsLicenseFile(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"LICENSE": true, "LICENSE.md": true, "License.txt": true, "COPYING": true, "LICENCE": true, //nolint:misspell // a real file name

		"LICENSE-MIT": true, "LICENSE_APACHE": true, "UNLICENSE": true, "main.go": false, "licenses.go": false,
	} {
		if got := isLicenseFile(name); got != want {
			t.Errorf("isLicenseFile(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestParseLicensePolicy(t *testing.T) {
	t.Parallel()
	p, err := ParseLicensePolicy(strings.NewReader("# c\nallow MIT ISC\nexception example.com/x reviewed by hand\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !p.Allow["MIT"] || !p.Allow["ISC"] || p.Exceptions["example.com/x"] != "reviewed by hand" {
		t.Errorf("policy = %+v", p)
	}
	for _, bad := range []string{"", "allow\n", "exception x\n", "other thing\n"} {
		if _, err := ParseLicensePolicy(strings.NewReader(bad)); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
}

func TestParseModules(t *testing.T) {
	t.Parallel()
	in := `{"Path":"example.com/m","Main":true}
{"Path":"a.example/x","Version":"v1.0.0","Dir":"/d/x"}
{"Path":"b.example/y","Version":"v2.0.0","Replace":{"Path":"../y","Dir":"/d/y"}}`
	mods, err := parseModules(strings.NewReader(in))
	if err != nil || len(mods) != 3 {
		t.Fatalf("mods = %v, err = %v", mods, err)
	}
	if !mods[0].Main || mods[1].Dir != "/d/x" || mods[2].Replace.Dir != "/d/y" {
		t.Errorf("mods = %+v", mods)
	}
	if _, err := parseModules(strings.NewReader("{bad")); err == nil {
		t.Error("expected a decode error")
	}
	if mods, err := parseModules(strings.NewReader("")); err != nil || len(mods) != 0 {
		t.Errorf("empty = %v, %v", mods, err)
	}
}

func TestCheckModules(t *testing.T) {
	root := writeTree(t, map[string]string{
		"mit/LICENSE":        mitText,
		"apache/LICENSE.txt": apache,
		"dual/LICENSE-MIT":   mitText,
		"dual/LICENSE-GPL":   gpl,
		"gpl/COPYING":        gpl,
		"unknown/LICENSE":    "custom terms",
		"none/README.md":     "no license here",
		"replaced/LICENSE":   bsd3,
	})
	mods := []Module{
		{Path: "example.com/m", Main: true},
		{Path: "a/mit", Version: "v1", Dir: filepath.Join(root, "mit")},
		{Path: "a/apache", Version: "v1", Dir: filepath.Join(root, "apache")},
		{Path: "a/dual", Version: "v1", Dir: filepath.Join(root, "dual")},
		{Path: "a/gpl", Version: "v1", Dir: filepath.Join(root, "gpl")},
		{Path: "a/unknown", Version: "v1", Dir: filepath.Join(root, "unknown")},
		{Path: "a/none", Version: "v1", Dir: filepath.Join(root, "none")},
		{Path: "a/nodir", Version: "v1"},
		{Path: "a/missingdir", Version: "v1", Dir: filepath.Join(root, "absent")},
		{Path: "a/replaced", Version: "v1", Dir: "/nowhere", Replace: &struct {
			Path string `json:"Path"`
			Dir  string `json:"Dir"`
		}{Path: "../r", Dir: filepath.Join(root, "replaced")}},
		{Path: "a/excepted", Version: "v1"},
	}
	pol := LicensePolicy{
		Allow:      map[string]bool{"MIT": true, "Apache-2.0": true, "BSD-3-Clause": true},
		Exceptions: map[string]string{"a/excepted": "reviewed"},
	}
	ok := map[string]bool{}
	for _, r := range CheckModules(mods, pol) {
		ok[r.Module] = r.OK
	}
	want := map[string]bool{
		"a/mit": true, "a/apache": true, "a/dual": true, "a/replaced": true, "a/excepted": true,
		"a/gpl": false, "a/unknown": false, "a/none": false, "a/nodir": false, "a/missingdir": false,
	}
	if len(ok) != len(want) {
		t.Fatalf("results = %v", ok)
	}
	for m, w := range want {
		if ok[m] != w {
			t.Errorf("%s: ok = %v, want %v", m, ok[m], w)
		}
	}
}

func TestRunLicenses(t *testing.T) {
	root := writeTree(t, map[string]string{
		"policy.txt":   "allow MIT\n",
		"bad.txt":      "nonsense\n",
		"good/LICENSE": mitText,
		"evil/COPYING": gpl,
		"unreadable/x": "",
	})
	inDir(t, root)
	var out, errb bytes.Buffer
	none := func() ([]Module, error) { return []Module{{Path: "example.com/m", Main: true}}, nil }
	if code := runLicenses([]string{"-policy", "policy.txt"}, &out, &errb, none); code != exitOK {
		t.Errorf("no deps: exit %d", code)
	}
	if !strings.Contains(out.String(), "nothing to check") {
		t.Errorf("out = %q", out.String())
	}
	out.Reset()
	good := func() ([]Module, error) { return []Module{{Path: "a/good", Version: "v1", Dir: "good"}}, nil }
	if code := runLicenses([]string{"-policy", "policy.txt"}, &out, &errb, good); code != exitOK || !strings.Contains(out.String(), "all licenses allowed") {
		t.Errorf("good: exit %d, out %q", code, out.String())
	}
	out.Reset()
	evil := func() ([]Module, error) {
		return []Module{{Path: "a/good", Version: "v1", Dir: "good"}, {Path: "a/evil", Version: "v1", Dir: "evil"}}, nil
	}
	if code := runLicenses([]string{"-policy", "policy.txt"}, &out, &errb, evil); code != exitFindings {
		t.Errorf("evil: exit %d", code)
	}
	if !strings.Contains(out.String(), "FAIL: no allowed license among GPL") {
		t.Errorf("out = %q", out.String())
	}
	excepted := func() ([]Module, error) { return []Module{{Path: "a/evil", Version: "v1", Dir: "evil"}}, nil }
	pf := "policy-ex.txt"
	if err := writeFile(pf, "allow MIT\nexception a/evil reviewed on 2026-01-01\n"); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := runLicenses([]string{"-policy", pf}, &out, &errb, excepted); code != exitOK || !strings.Contains(out.String(), "exception: reviewed on 2026-01-01") {
		t.Errorf("exception: exit %d, out %q", code, out.String())
	}
	broken := func() ([]Module, error) { return nil, errors.New("go list failed") }
	if code := runLicenses([]string{"-policy", "policy.txt"}, &out, &errb, broken); code != exitFailure {
		t.Errorf("lister error: exit %d", code)
	}
	if code := runLicenses([]string{"-policy", "missing.txt"}, &out, &errb, good); code != exitFailure {
		t.Errorf("missing policy: exit %d", code)
	}
	if code := runLicenses([]string{"-policy", "bad.txt"}, &out, &errb, good); code != exitFailure {
		t.Errorf("bad policy: exit %d", code)
	}
	if code := runLicenses([]string{"-bogus"}, &out, &errb, good); code != exitUsage {
		t.Errorf("bad flag: exit %d", code)
	}
}

func TestGoListModules(t *testing.T) {
	// The repository's own module has no dependencies, so this lists only itself,
	// and needs no network. It exercises the real go command path.
	mods, err := goListModules()
	if err != nil {
		t.Skipf("go list unavailable here: %v", err)
	}
	if len(mods) == 0 || !mods[0].Main {
		t.Errorf("mods = %+v", mods)
	}
}
