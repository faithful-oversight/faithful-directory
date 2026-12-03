// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

// Each case is a way around the LDAP-filter or clock rule that a purely literal check
// would miss. want lists the rules that must fire; nil means the code is fine.
func TestBypasses(t *testing.T) {
	t.Parallel()
	pol := DefaultPolicy()
	pol.ClockAllowed = []string{"internal/clock"}
	ldap := []string{ruleLDAPFilter}
	clock := []string{ruleTimeNow}
	tests := []struct {
		name string
		file string
		src  string
		want []string
	}{
		// --- LDAP filters: format strings held elsewhere
		{"const format string", "internal/a/a.go",
			"package p\nimport \"fmt\"\nconst f = \"(&(objectClass=user)(cn=%s))\"\nfunc g(u string) string { return fmt.Sprintf(f, u) }\n", ldap},
		{"var format string", "internal/a/a.go",
			"package p\nimport \"fmt\"\nvar f = \"(cn=%s)\"\nfunc g(u string) string { return fmt.Sprintf(f, u) }\n", ldap},
		{"local format string", "internal/a/a.go",
			"package p\nimport \"fmt\"\nfunc g(u string) string { f := \"(|(cn=%s)(mail=%s))\"; return fmt.Sprintf(f, u, u) }\n", ldap},
		{"format made of consts", "internal/a/a.go",
			"package p\nimport \"fmt\"\nconst a = \"(&(objectClass=\"\nconst b = a + \"%s))\"\nfunc g(u string) string { return fmt.Sprintf(b, u) }\n", ldap},
		{"fragment only format", "internal/a/a.go",
			"package p\nimport \"fmt\"\nfunc g(u string) string { return fmt.Sprintf(\"(&%s)\", u) }\n", ldap},
		{"presence test format", "internal/a/a.go",
			"package p\nimport \"fmt\"\nfunc g(u string) string { return fmt.Sprintf(\"%s=*)\", u) }\n", ldap},
		{"const format without values is fine", "internal/a/a.go",
			"package p\nimport \"fmt\"\nconst f = \"(objectClass=user)\"\nfunc g() string { return fmt.Sprint(f) }\n", nil},

		// --- concatenation with named constants
		{"const prefix concat", "internal/a/a.go",
			"package p\nconst pre = \"(&(objectClass=user)(cn=\"\nfunc g(u string) string { return pre + u + \"))\" }\n", ldap},
		{"fragment concat", "internal/a/a.go",
			"package p\nfunc g(u string) string { return \"(|\" + u + \")\" }\n", ldap},
		{"objectClass fragment concat", "internal/a/a.go",
			"package p\nfunc g(u string) string { return \"(objectClass=\" + u + \")\" }\n", ldap},
		{"all constants concat is fine", "internal/a/a.go",
			"package p\nconst a = \"(objectClass=\"\nconst b = a + \"user)\"\n", nil},
		{"a name rebound to data is not a constant", "internal/a/a.go",
			"package p\nfunc g(u string) string { x := \"cn\"; x = u; return \"(objectClass=\" + x }\n", ldap},

		// --- strings.Builder, bytes.Buffer, +=, append, Join, Replace
		{"strings.Builder", "internal/a/a.go",
			"package p\nimport \"strings\"\nfunc g(u string) string { var b strings.Builder; b.WriteString(\"(&(objectClass=user)(cn=\"); b.WriteString(u); b.WriteString(\"))\"); return b.String() }\n", ldap},
		{"strings.Builder value first", "internal/a/a.go",
			"package p\nimport \"strings\"\nfunc g(u string) string { var b strings.Builder; b.WriteString(u); b.WriteString(\"(objectClass=*)\"); return b.String() }\n", ldap},
		{"bytes.Buffer Write", "internal/a/a.go",
			"package p\nimport \"bytes\"\nfunc g(u []byte) string { var b bytes.Buffer; b.Write([]byte(\"(|(cn=\")); b.Write(u); return b.String() }\n", ldap},
		{"Builder through a struct field", "internal/a/a.go",
			"package p\nimport \"strings\"\ntype q struct{ b strings.Builder }\nfunc (x *q) g(u string) { x.b.WriteString(\"(&(a=\"); x.b.WriteString(u) }\n", ldap},
		{"+= concatenation", "internal/a/a.go",
			"package p\nfunc g(u string) string { s := \"(&(objectClass=user)\"; s += \"(cn=\" + u + \"))\"; return s }\n", []string{ruleLDAPFilter, ruleLDAPFilter}},
		{"+= with a value only", "internal/a/a.go",
			"package p\nfunc g(u string) string { s := \"(&(objectClass=user)\"; s += u; return s }\n", ldap},
		{"x = x + value", "internal/a/a.go",
			"package p\nfunc g(u string) string { s := \"(&(objectClass=user)\"; s = s + u; return s }\n", ldap},
		{"append and Join", "internal/a/a.go",
			"package p\nimport \"strings\"\nfunc g(u string) string { var p []string; p = append(p, \"(objectClass=user)\"); p = append(p, u); return strings.Join(p, \"\") }\n", ldap},
		{"Join of a literal slice", "internal/a/a.go",
			"package p\nimport \"strings\"\nfunc g(u string) string { return strings.Join([]string{\"(&(objectClass=user)\", u, \")\"}, \"\") }\n", ldap},
		{"ReplaceAll into filter text", "internal/a/a.go",
			"package p\nimport \"strings\"\nfunc g(u string) string { return strings.ReplaceAll(\"(&(objectClass=user)(cn=X))\", \"X\", u) }\n", ldap},
		{"Replace with constants is fine", "internal/a/a.go",
			"package p\nimport \"strings\"\nfunc g() string { return strings.ReplaceAll(\"(&(objectClass=user)(cn=X))\", \"X\", \"y\") }\n", nil},
		{"Builder of plain text is fine", "internal/a/a.go",
			"package p\nimport \"strings\"\nfunc g(u string) string { var b strings.Builder; b.WriteString(\"hello \"); b.WriteString(u); return b.String() }\n", nil},
		{"filter text alone is fine", "internal/a/a.go",
			"package p\nimport \"strings\"\nfunc g() string { var b strings.Builder; b.WriteString(\"(objectClass=user)\"); return b.String() }\n", nil},
		{"two builders do not mix", "internal/a/a.go",
			"package p\nimport \"strings\"\nfunc g(u string) { var a, b strings.Builder; a.WriteString(\"(objectClass=user)\"); b.WriteString(u) }\n", nil},
		{"builder bypass allowed in ldapx", "internal/ldapx/a.go",
			"package p\nimport \"strings\"\nfunc g(u string) string { var b strings.Builder; b.WriteString(\"(cn=\"); b.WriteString(u); return b.String() }\n", nil},

		// --- NewReplacer and templates
		{"NewReplacer chained", "internal/a/a.go",
			"package p\nimport \"strings\"\nfunc g(u string) string { return strings.NewReplacer(\"{u}\", u).Replace(\"(&(objectClass=user)(cn={u}))\") }\n", ldap},
		{"NewReplacer in a variable", "internal/a/a.go",
			"package p\nimport \"strings\"\nfunc g(u string) string { r := strings.NewReplacer(\"{u}\", u); return r.Replace(\"(cn={u})\") }\n", ldap},
		{"NewReplacer in a package var", "internal/a/a.go",
			"package p\nimport \"strings\"\nvar r = strings.NewReplacer(\"{u}\", other())\nfunc other() string { return \"\" }\nfunc g() string { return r.Replace(\"(|(cn={u}))\") }\n", ldap},
		{"NewReplacer with constants is fine", "internal/a/a.go",
			"package p\nimport \"strings\"\nfunc g() string { return strings.NewReplacer(\"{u}\", \"x\").Replace(\"(cn={u})\") }\n", nil},
		{"NewReplacer on plain text is fine", "internal/a/a.go",
			"package p\nimport \"strings\"\nfunc g(u string) string { return strings.NewReplacer(\"{u}\", u).Replace(\"hello {u}\") }\n", nil},
		{"NewReplacer allowed in ldapx", "internal/ldapx/a.go",
			"package p\nimport \"strings\"\nfunc g(u string) string { return strings.NewReplacer(\"{u}\", u).Replace(\"(cn={u})\") }\n", nil},
		{"text/template", "internal/a/a.go",
			"package p\nimport \"text/template\"\nvar t = template.Must(template.New(\"f\").Parse(\"(&(objectClass=user)(cn={{.U}}))\"))\n", ldap},
		{"html/template with a const", "internal/a/a.go",
			"package p\nimport \"html/template\"\nconst src = \"(|(mail={{.M}}))\"\nvar t, _ = template.New(\"f\").Parse(src)\n", ldap},
		{"template of plain text is fine", "internal/a/a.go",
			"package p\nimport \"text/template\"\nvar t = template.Must(template.New(\"f\").Parse(\"hello {{.U}}\"))\n", nil},
		{"template allowed in ldapx", "internal/ldapx/a.go",
			"package p\nimport \"text/template\"\nvar t = template.Must(template.New(\"f\").Parse(\"(cn={{.U}})\"))\n", nil},
		{"Parse without a template import is fine", "internal/a/a.go",
			"package p\ntype x struct{}\nfunc (x) Parse(string) {}\nfunc g() { x{}.Parse(\"(cn=1)\") }\n", nil},

		// --- clock: method values, aliases, arguments, Since and Until
		{"time.Since", "internal/a/a.go", "package p\nimport \"time\"\nfunc g(t time.Time) time.Duration { return time.Since(t) }\n", clock},
		{"time.Until", "internal/a/a.go", "package p\nimport \"time\"\nfunc g(t time.Time) time.Duration { return time.Until(t) }\n", clock},
		{"method value assigned", "internal/a/a.go", "package p\nimport \"time\"\nfunc g() { now := time.Now; _ = now() }\n", clock},
		{"method value as argument", "internal/a/a.go", "package p\nimport \"time\"\nfunc use(func() time.Time) {}\nfunc g() { use(time.Now) }\n", clock},
		{"method value in a struct", "internal/a/a.go", "package p\nimport \"time\"\ntype c struct{ now func() time.Time }\nfunc g() c { return c{now: time.Now} }\n", clock},
		{"Since as a value", "internal/a/a.go", "package p\nimport \"time\"\nvar f = time.Since\n", clock},
		{"import alias", "internal/a/a.go", "package p\nimport tm \"time\"\nfunc g() tm.Time { return tm.Now() }\n", clock},
		{"import alias method value", "internal/a/a.go", "package p\nimport tm \"time\"\nvar f = tm.Until\n", clock},
		{"dot import call", "internal/a/a.go", "package p\nimport . \"time\"\nfunc g() Time { return Now() }\n", clock},
		{"dot import since", "internal/a/a.go", "package p\nimport . \"time\"\nfunc g(t Time) Duration { return Since(t) }\n", clock},
		{"dot import ignores a local Now", "internal/a/a.go", "package p\nimport . \"time\"\nfunc Now() int { return 1 }\nvar _ = Now()\nvar _ Duration\n", nil},
		{"dot import ignores fields and keys", "internal/a/a.go", "package p\nimport . \"time\"\ntype s struct{ Now int }\nfunc g(x s) int { return s{Now: 1}.Now + x.Now }\nvar _ Duration\n", nil},
		{"time.After", "internal/a/a.go", "package p\nimport \"time\"\nfunc g() { <-time.After(time.Second) }\n", clock},
		{"time.Tick", "internal/a/a.go", "package p\nimport \"time\"\nvar c = time.Tick(time.Second)\n", clock},
		{"time.NewTimer", "internal/a/a.go", "package p\nimport \"time\"\nvar t = time.NewTimer(time.Second)\n", clock},
		{"time.NewTicker", "internal/a/a.go", "package p\nimport \"time\"\nvar t = time.NewTicker(time.Second)\n", clock},
		{"time.AfterFunc", "internal/a/a.go", "package p\nimport \"time\"\nvar t = time.AfterFunc(time.Second, func() {})\n", clock},
		{"timer function as a value", "internal/a/a.go", "package p\nimport \"time\"\nvar f = time.After\n", clock},
		{"timer through an alias", "internal/a/a.go", "package p\nimport tm \"time\"\nvar f = tm.NewTicker\n", clock},
		{"dot import timer", "internal/a/a.go", "package p\nimport . \"time\"\nvar t = NewTimer(Second)\n", clock},
		{"timers in a clock file", "internal/clock/c.go", "package p\nimport \"time\"\nvar a, b, c, d, e = time.After, time.Tick, time.NewTimer, time.NewTicker, time.AfterFunc\n", nil},
		{"timers in tests", "internal/a/a_test.go", "package p\nimport \"time\"\nvar a = time.After(time.Second)\n", nil},
		{"Sleep and Duration are fine", "internal/a/a.go", "package p\nimport \"time\"\nfunc g() { time.Sleep(time.Millisecond) }\n", nil},
		{"clock files may use every clock function", "internal/clock/c.go", "package p\nimport \"time\"\nvar a, b, c = time.Now, time.Since, time.Until\n", nil},
		{"tests may use the clock", "internal/a/a_test.go", "package p\nimport \"time\"\nvar a, b, c = time.Now, time.Since, time.Until\n", nil},
		{"other time functions are fine", "internal/a/a.go", "package p\nimport \"time\"\nvar a = time.Second\nvar b = time.Date\nvar c = time.Duration(5)\n", nil},
		{"a local named time is not the package", "internal/a/a.go", "package p\ntype T struct{}\nfunc (T) Now() int { return 1 }\nfunc g(time T) int { return time.Now() }\n", nil},
		{"one reference is one finding", "internal/a/a.go", "package p\nimport \"time\"\nvar _ = time.Now()\n", clock},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := rulesOf(t, tc.file, tc.src, pol)
			if !sameRules(got, tc.want) {
				t.Errorf("rules = %v, want %v\n%s", got, tc.want, tc.src)
			}
		})
	}
}
