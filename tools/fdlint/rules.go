// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ldapFilterRE matches text that looks like part of an LDAP search filter: an
// opening parenthesis, an attribute description, and a comparison operator.
var ldapFilterRE = regexp.MustCompile(`\(\s*[&|!]?\s*\(?\s*[A-Za-z][A-Za-z0-9.;-]*\s*[~<>:]?=`)

// markerRE finds work markers in comments. A marker is acceptable only when it
// carries an issue reference, such as "(#123)" or "(owner/repo#123)" or a URL.
var (
	markerRE      = regexp.MustCompile(`\b(TODO|FIXME|XXX|HACK)\b`)
	markerIssueRE = regexp.MustCompile(`\b(TODO|FIXME|XXX|HACK)\((#[0-9]+|[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#[0-9]+|https?://[^)\s]+)\)`)
	nolintRE      = regexp.MustCompile(`^//\s*nolint\b(:[A-Za-z0-9_,-]+)?\s*(?://\s*(.*))?$`)
	ignoreRE      = regexp.MustCompile(`^//\s*` + directivePrefixText + `\s+([A-Za-z0-9_,-]+)\s*(?:--\s*(.*))?$`)
)

const minReasonLen = 8

// fileCtx carries what each check needs to know about the file being read.
type fileCtx struct {
	fset    *token.FileSet
	path    string // slash-separated, relative to the repository root
	dir     string
	pkg     string
	isTest  bool
	pol     Policy
	imports map[string]string // local name -> import path
	out     []Finding

	strvals  map[string]string    // names bound to constant strings (see collectStrings)
	dynNames map[string]bool      // names also bound to non-constant values
	reps     map[string]bool      // names bound to strings.NewReplacer; true if it takes values
	acc      map[string]*accState // string accumulators of the declaration being read
	skip     map[*ast.Ident]bool  // identifiers that are field names or keys, not values
	dotTime  bool                 // package time was imported with a dot
}

func (c *fileCtx) add(pos token.Pos, rule, format string, args ...any) {
	if c.pol.Disabled[rule] {
		return
	}
	p := c.fset.Position(pos)
	c.out = append(c.out, Finding{
		File: c.path, Line: p.Line, Col: p.Column, Rule: rule,
		Message: fmt.Sprintf(format, args...),
	})
}

// CheckGoFile parses one Go file and returns its findings, after applying any
// //fdlint:ignore directives. path is slash-separated and relative to the root.
func CheckGoFile(filePath string, src []byte, pol Policy) ([]Finding, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filePath, src, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", filePath, err)
	}
	if isGenerated(f) {
		return nil, nil
	}
	c := &fileCtx{
		fset:    fset,
		path:    filePath,
		dir:     path.Dir(filePath),
		pkg:     f.Name.Name,
		isTest:  strings.HasSuffix(filePath, "_test.go"),
		pol:     pol,
		imports: map[string]string{},
	}
	c.checkImports(f)
	c.collectStrings(f)
	c.checkDecls(f)
	c.checkComments(f)
	out := applyIgnores(c.out, ignoresOf(c, f))
	sortFindings(out)
	return out, nil
}

// isGenerated reports whether the file carries the standard generated-code marker.
func isGenerated(f *ast.File) bool {
	for _, cg := range f.Comments {
		if cg.Pos() > f.Package {
			break
		}
		for _, cm := range cg.List {
			if strings.HasPrefix(cm.Text, "// Code generated ") && strings.HasSuffix(cm.Text, " DO NOT EDIT.") {
				return true
			}
		}
	}
	return false
}

func (c *fileCtx) checkImports(f *ast.File) {
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		name := path.Base(p)
		if p == "math/rand/v2" {
			name = "rand"
		}
		if imp.Name != nil {
			name = imp.Name.Name
		}
		c.imports[name] = p
		if name == "." && p == "time" {
			c.dotTime = true
		}
		c.checkImportPath(imp, p)
	}
}

func (c *fileCtx) checkImportPath(imp *ast.ImportSpec, p string) {
	switch p {
	case "os/exec":
		if !c.allowed(c.pol.ExecAllowed) {
			c.add(imp.Pos(), ruleExecImport,
				"os/exec is allowed only in approved packages (%s); run external programs through one of them",
				strings.Join(c.pol.ExecAllowed, ", "))
		}
	case "math/rand", "math/rand/v2":
		if !c.isTest && !c.allowed(c.pol.RandAllowed) {
			c.add(imp.Pos(), ruleMathRand,
				"%s is predictable; use crypto/rand, or an injected source for non-security code", p)
		}
	case "log":
		if !c.isTest && c.pkg != "main" && !c.allowed(c.pol.LogAllowed) {
			c.add(imp.Pos(), ruleStdlibLog, "use log/slog through internal/logging, not the log package")
		}
	}
}

// pkgOf returns the import path that a selector's qualifier names, if any.
func (c *fileCtx) pkgOf(x ast.Expr) string {
	id, ok := x.(*ast.Ident)
	if !ok {
		return ""
	}
	return c.imports[id.Name]
}

func (c *fileCtx) checkDecls(f *ast.File) {
	// seen holds the inner "+" nodes of a concatenation already examined as part of
	// its outermost chain, so one chain is reported once.
	seen := map[*ast.BinaryExpr]bool{}
	c.skip = map[*ast.Ident]bool{}
	for _, d := range f.Decls {
		c.acc = map[string]*accState{}
		fn := ""
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil {
			fn = fd.Name.Name
		}
		ast.Inspect(d, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.CallExpr:
				c.checkCall(v, fn)
			case *ast.BinaryExpr:
				c.checkConcat(v, seen)
			case *ast.SelectorExpr:
				c.skip[v.Sel] = true
				c.checkSelector(v)
			case *ast.AssignStmt:
				c.checkAssign(v)
			case *ast.Ident:
				c.checkDotTime(v)
			case *ast.KeyValueExpr:
				if id, ok := v.Key.(*ast.Ident); ok {
					c.skip[id] = true
					if id.Name == "InsecureSkipVerify" {
						c.add(id.Pos(), ruleInsecureTLS, insecureTLSMessage)
					}
				}
			case *ast.CompositeLit:
				c.checkLiteral(v)
			}
			return true
		})
	}
}

const insecureTLSMessage = "InsecureSkipVerify disables certificate checks; configure a trust store instead"

func (c *fileCtx) checkCall(call *ast.CallExpr, enclosing string) {
	c.checkBuilderCall(call)
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		if fun.Name == "panic" && !c.isTest && !c.panicAllowed(enclosing) {
			c.add(call.Pos(), rulePanic, "panic is allowed only in main and init of a command; return an error")
		}
	case *ast.SelectorExpr:
		c.checkQualifiedCall(call, fun)
	}
}

// panicAllowed reports whether a panic in the named top-level function is
// permitted: only main and init of a command.
func (c *fileCtx) panicAllowed(enclosing string) bool {
	if c.allowed(c.pol.PanicAllowed) {
		return true
	}
	return c.pkg == "main" && (enclosing == "main" || enclosing == "init")
}

// allowed reports whether the file is listed, or sits in a listed directory.
func (c *fileCtx) allowed(list []string) bool {
	return slices.Contains(list, c.path) || under(c.dir, list)
}

func (c *fileCtx) checkQualifiedCall(call *ast.CallExpr, sel *ast.SelectorExpr) {
	switch c.pkgOf(sel.X) {
	case "fmt":
		c.checkFmtCall(call, sel.Sel.Name)
	case "net/http":
		if c.isTest {
			return // tests talk to httptest servers, and go test has its own timeout
		}
		switch sel.Sel.Name {
		case "Get", "Head", "Post", "PostForm":
			c.add(call.Pos(), ruleHTTPDefault,
				"http.%s uses the default client, which has no timeout; use a client with a timeout and a context", sel.Sel.Name)
		case "ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS":
			c.add(call.Pos(), ruleHTTPServerTO,
				"http.%s builds a server with no timeouts; construct an http.Server with ReadHeaderTimeout", sel.Sel.Name)
		}
	case "strings":
		c.checkStringsCall(call, sel.Sel.Name)
	}
}

// checkFmtCall flags fmt calls whose literal text looks like an LDAP filter
// while also formatting values into it.
func (c *fileCtx) checkFmtCall(call *ast.CallExpr, name string) {
	if c.allowed(c.pol.LDAPAllowed) {
		return
	}
	var formats []ast.Expr
	switch name {
	case "Sprintf":
		formats = firstN(call.Args, 1)
	case "Fprintf", "Appendf":
		if len(call.Args) > 1 {
			formats = call.Args[1:2]
		}
	case "Sprint", "Sprintln":
		formats = call.Args
	default:
		return
	}
	for _, e := range formats {
		if s, ok := c.constString(e); ok && isFilterText(s) && len(call.Args) > 1 {
			c.add(call.Pos(), ruleLDAPFilter,
				"do not build LDAP filters with fmt.%s; use the escaping builders in internal/ldapx", name)
			return
		}
	}
}

func firstN(args []ast.Expr, n int) []ast.Expr {
	if len(args) < n {
		return args
	}
	return args[:n]
}

// checkConcat flags string concatenation that splices a value into an LDAP
// filter literal. It reports once per chain of "+" operators.
func (c *fileCtx) checkConcat(b *ast.BinaryExpr, seen map[*ast.BinaryExpr]bool) {
	if b.Op != token.ADD || seen[b] {
		return
	}
	var operands []ast.Expr
	flattenAdd(b, &operands, seen)
	if c.allowed(c.pol.LDAPAllowed) {
		return
	}
	filterLit, dynamic := false, false
	for _, e := range operands {
		s, ok := c.constString(e)
		if !ok {
			dynamic = true
			continue
		}
		if isFilterText(s) {
			filterLit = true
		}
	}
	if filterLit && dynamic {
		c.add(b.Pos(), ruleLDAPFilter,
			"do not build LDAP filters by concatenation; use the escaping builders in internal/ldapx")
	}
}

// flattenAdd lists the operands of a chain of "+" and marks the inner nodes seen.
func flattenAdd(e ast.Expr, out *[]ast.Expr, seen map[*ast.BinaryExpr]bool) {
	b, ok := e.(*ast.BinaryExpr)
	if !ok || b.Op != token.ADD {
		*out = append(*out, e)
		return
	}
	seen[b] = true // the outermost node is marked too; it is being handled already
	flattenAdd(b.X, out, seen)
	flattenAdd(b.Y, out, seen)
}

func (c *fileCtx) checkSelector(sel *ast.SelectorExpr) {
	if clockFuncs[sel.Sel.Name] && c.pkgOf(sel.X) == "time" {
		c.checkClockRef(sel.Pos(), sel.Sel.Name)
	}
	switch {
	case sel.Sel.Name == "InsecureSkipVerify":
		c.add(sel.Sel.Pos(), ruleInsecureTLS, insecureTLSMessage)
	case sel.Sel.Name == "DefaultClient" && c.pkgOf(sel.X) == "net/http" && !c.isTest:
		c.add(sel.Pos(), ruleHTTPDefault, "http.DefaultClient has no timeout; use a client with a timeout and a context")
	}
}

func (c *fileCtx) checkLiteral(lit *ast.CompositeLit) {
	sel, ok := lit.Type.(*ast.SelectorExpr)
	if !ok || c.isTest || c.pkgOf(sel.X) != "net/http" {
		return
	}
	switch sel.Sel.Name {
	case "Client":
		if !hasKey(lit, "Timeout") {
			c.add(lit.Pos(), ruleHTTPClientTO, "http.Client needs a Timeout")
		}
	case "Server":
		if !hasKey(lit, "ReadHeaderTimeout") {
			c.add(lit.Pos(), ruleHTTPServerTO, "http.Server needs ReadHeaderTimeout")
		}
	}
}

func hasKey(lit *ast.CompositeLit, name string) bool {
	for _, e := range lit.Elts {
		kv, ok := e.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if id, ok := kv.Key.(*ast.Ident); ok && id.Name == name {
			return true
		}
	}
	return false
}

// checkComments applies the comment rules: work markers need an issue link, and
// //nolint needs named linters and a reason.
func (c *fileCtx) checkComments(f *ast.File) {
	for _, cg := range f.Comments {
		for _, cm := range cg.List {
			c.checkMarker(cm)
			c.checkNolint(cm)
		}
	}
}

func (c *fileCtx) checkMarker(cm *ast.Comment) {
	if bad := unlinkedMarker(cm.Text); bad != "" {
		c.add(cm.Pos(), ruleTodoIssue, "%s needs an issue link, for example %s(#123)", bad, bad)
	}
}

// unlinkedMarker returns the first work marker in text that has no issue link.
func unlinkedMarker(text string) string {
	for _, loc := range markerRE.FindAllStringIndex(text, -1) {
		if !linkedAt(text[loc[0]:]) {
			return text[loc[0]:loc[1]]
		}
	}
	return ""
}

// linkedAt reports whether text begins with a work marker that has an issue link.
func linkedAt(text string) bool {
	m := markerIssueRE.FindStringIndex(text)
	return len(m) == 2 && m[0] == 0
}

func (c *fileCtx) checkNolint(cm *ast.Comment) {
	m := nolintRE.FindStringSubmatch(cm.Text)
	if m == nil {
		return
	}
	if m[1] == "" {
		c.add(cm.Pos(), ruleNolintReason, "//nolint must name the linter, for example //nolint:gosec // reason")
	}
	if len(strings.TrimSpace(m[2])) < minReasonLen {
		c.add(cm.Pos(), ruleNolintReason, "//nolint needs a reason after a second //")
	}
}

// ignore is one parsed //fdlint:ignore directive.
type ignore struct {
	line  int
	rules map[string]bool
}

// ignoresOf parses the directives in a file. A directive without a reason, or
// naming an unknown rule, is itself reported and never suppresses anything.
func ignoresOf(c *fileCtx, f *ast.File) []ignore {
	var out []ignore
	for _, cg := range f.Comments {
		for _, cm := range cg.List {
			m := ignoreRE.FindStringSubmatch(cm.Text)
			if m == nil {
				continue
			}
			if len(strings.TrimSpace(m[2])) < minReasonLen {
				c.add(cm.Pos(), ruleIgnoreReason, "//fdlint:ignore needs a reason: //fdlint:ignore <rule> -- <reason>")
				continue
			}
			ig := ignore{line: c.fset.Position(cm.Pos()).Line, rules: map[string]bool{}}
			valid := true
			for r := range strings.SplitSeq(m[1], ",") {
				if !knownRule(r) {
					c.out = append(c.out, Finding{
						File: c.path, Line: ig.line, Col: c.fset.Position(cm.Pos()).Column,
						Rule: ruleIgnoreUnknown, Message: fmt.Sprintf("unknown rule %q in //fdlint:ignore", r),
					})
					valid = false
					continue
				}
				ig.rules[r] = true
			}
			if valid {
				out = append(out, ig)
			}
		}
	}
	return out
}

// applyIgnores drops findings that a directive on the same or the previous line
// names. The directive findings themselves are never dropped.
func applyIgnores(findings []Finding, igs []ignore) []Finding {
	var kept []Finding
	for _, f := range findings {
		if f.Rule == ruleIgnoreReason || f.Rule == ruleIgnoreUnknown || !ignored(f, igs) {
			kept = append(kept, f)
		}
	}
	return kept
}

func ignored(f Finding, igs []ignore) bool {
	for _, ig := range igs {
		if ig.rules[f.Rule] && (ig.line == f.Line || ig.line == f.Line-1) {
			return true
		}
	}
	return false
}

// textExts are the non-Go file types scanned for unlinked work markers. The
// text check looks only at "#" comments.
var textExts = map[string]bool{
	".sh": true, ".bash": true, ".py": true, ".yml": true, ".yaml": true,
	".toml": true, ".env": true, ".mk": true, ".in": true, ".ini": true,
}

func isTextSource(p string) bool {
	base := path.Base(p)
	return base == "Makefile" || textExts[path.Ext(p)]
}

// CheckTextFile looks for unlinked work markers in the "#" comments of a
// script, workflow or configuration file.
func CheckTextFile(filePath string, src []byte, pol Policy) []Finding {
	if pol.Disabled[ruleTodoIssue] {
		return nil
	}
	var out []Finding
	for i, line := range strings.Split(string(src), "\n") {
		idx := strings.Index(line, "#")
		if idx < 0 {
			continue
		}
		if bad := unlinkedMarker(line[idx:]); bad != "" {
			out = append(out, Finding{
				File: filePath, Line: i + 1, Col: idx + 1, Rule: ruleTodoIssue,
				Message: fmt.Sprintf("%s needs an issue link, for example %s(#123)", bad, bad),
			})
		}
	}
	return out
}

func runRules(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("rules", flag.ContinueOnError)
	flags.SetOutput(stderr)
	policyFile := flags.String("policy", "", "policy file (default: built-in policy)")
	format := flags.String("format", "text", "output format: text or github")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if *format != "text" && *format != "github" {
		fmt.Fprintf(stderr, "fdlint rules: unknown format %q\n", *format)
		return exitUsage
	}
	pol, err := loadPolicy(*policyFile)
	if err != nil {
		fmt.Fprintf(stderr, "fdlint rules: %v\n", err)
		return exitFailure
	}
	roots := flags.Args()
	if len(roots) == 0 {
		roots = []string{"."}
	}
	all, checked, err := checkTree(roots, pol)
	if err != nil {
		fmt.Fprintf(stderr, "fdlint rules: %v\n", err)
		return exitFailure
	}
	sortFindings(all)
	printFindings(stdout, all, *format)
	if len(all) > 0 {
		fmt.Fprintf(stderr, "fdlint rules: %d finding(s) in %d file(s) checked\n", len(all), checked)
		return exitFindings
	}
	fmt.Fprintf(stdout, "fdlint rules: %d files checked, no findings\n", checked)
	return exitOK
}

// loadPolicy reads the policy file, or returns the built-in policy for "".
func loadPolicy(file string) (Policy, error) {
	if file == "" {
		return DefaultPolicy(), nil
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return Policy{}, fmt.Errorf("reading policy: %w", err)
	}
	return ParsePolicy(bytes.NewReader(data))
}

// checkTree applies the Go and text checks to every file under the roots and
// returns the findings and the number of files checked.
func checkTree(roots []string, pol Policy) ([]Finding, int, error) {
	files, err := walkFiles(roots)
	if err != nil {
		return nil, 0, err
	}
	var all []Finding
	checked := 0
	for _, file := range files {
		isGo := strings.HasSuffix(file, ".go")
		if !isGo && !isTextSource(file) {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			return nil, 0, fmt.Errorf("reading %s: %w", file, err)
		}
		checked++
		if !isGo {
			all = append(all, CheckTextFile(file, src, pol)...)
			continue
		}
		found, err := CheckGoFile(file, src, pol)
		if err != nil {
			return nil, 0, err
		}
		all = append(all, found...)
	}
	return all, checked, nil
}
