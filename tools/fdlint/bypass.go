// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"go/ast"
	"go/token"
	"regexp"
	"strconv"
	"strings"
)

// This file closes the easy ways around the LDAP-filter and clock rules. The checks
// stay syntactic and per file, so they are heuristics, not proofs. They catch:
//
//   - format strings and filter text held in const and var declarations or local
//     variables, and built from constants joined with "+";
//   - filters assembled piece by piece with strings.Builder or bytes.Buffer
//     (WriteString, Write), "+=", append and strings.Join, or by strings.ReplaceAll,
//     strings.NewReplacer, or a text/template or html/template Parse;
//   - the clock functions time.Now, time.Since, time.Until, time.After, time.Tick,
//     time.NewTimer, time.NewTicker and time.AfterFunc used as method values, passed
//     as arguments, assigned to variables, or reached through an import alias or a
//     dot import.
//
// A value that crosses a function boundary (a filter prefix passed as a parameter)
// is out of reach; the escaping builders in internal/ldapx remain the real defense.

// ldapFragmentRE matches fragments that only appear in LDAP filters: a boolean
// operator group, an objectClass test, or a presence test.
var ldapFragmentRE = regexp.MustCompile(`(?i)\(\s*[&|]|\(\s*objectClass\b|=\*\)`)

// isFilterText reports whether constant text looks like (part of) an LDAP filter.
func isFilterText(s string) bool {
	return ldapFilterRE.MatchString(s) || ldapFragmentRE.MatchString(s)
}

// clockFuncs are the functions of package time that read the clock or start timers
// from it; logic that uses them cannot be tested without waiting.
var clockFuncs = map[string]bool{
	"Now": true, "Since": true, "Until": true,
	"After": true, "Tick": true, "NewTimer": true, "NewTicker": true, "AfterFunc": true,
}

// accState records, for one string accumulator, whether filter text and non-constant
// data have both been added to it.
type accState struct {
	filter, dynamic, reported bool
}

// collectStrings records which names are bound to constant strings, and which names
// are ever bound to anything else. Two passes let a constant refer to an earlier one.
func (c *fileCtx) collectStrings(f *ast.File) {
	c.strvals = map[string]string{}
	c.dynNames = map[string]bool{}
	c.reps = map[string]bool{}
	for range 2 {
		ast.Inspect(f, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.ValueSpec:
				c.bindSpec(v)
				c.trackSpec(v)
			case *ast.AssignStmt:
				c.bindAssign(v)
				c.trackAssign(v)
			}
			return true
		})
	}
}

func (c *fileCtx) trackAssign(v *ast.AssignStmt) {
	if len(v.Lhs) != len(v.Rhs) {
		return
	}
	for i, lhs := range v.Lhs {
		if id, ok := lhs.(*ast.Ident); ok {
			c.trackReplacer(id.Name, v.Rhs[i])
		}
	}
}

// trackSpec remembers "var r = strings.NewReplacer(...)" declarations.
func (c *fileCtx) trackSpec(v *ast.ValueSpec) {
	for i, name := range v.Names {
		if i < len(v.Values) {
			c.trackReplacer(name.Name, v.Values[i])
		}
	}
}

func (c *fileCtx) bindSpec(v *ast.ValueSpec) {
	for i, name := range v.Names {
		if i < len(v.Values) {
			c.bind(name.Name, v.Values[i])
		}
	}
}

func (c *fileCtx) bindAssign(v *ast.AssignStmt) {
	if len(v.Lhs) != len(v.Rhs) {
		return
	}
	for i, lhs := range v.Lhs {
		if id, ok := lhs.(*ast.Ident); ok {
			c.bind(id.Name, v.Rhs[i])
		}
	}
}

func (c *fileCtx) bind(name string, value ast.Expr) {
	if name == "_" {
		return
	}
	s, ok := c.constString(value)
	if !ok {
		c.dynNames[name] = true
		return
	}
	if !strings.Contains(c.strvals[name], s) {
		c.strvals[name] += "\n" + s
	}
}

// constString evaluates an expression made only of string literals, names bound to
// constants, parentheses, "+", and []byte or string conversions of those.
func (c *fileCtx) constString(e ast.Expr) (string, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(v.Value)
		return s, err == nil
	case *ast.ParenExpr:
		return c.constString(v.X)
	case *ast.Ident:
		s, ok := c.strvals[v.Name]
		return s, ok && !c.dynNames[v.Name]
	case *ast.BinaryExpr:
		if v.Op != token.ADD {
			return "", false
		}
		x, okX := c.constString(v.X)
		y, okY := c.constString(v.Y)
		return x + y, okX && okY
	case *ast.CallExpr:
		if len(v.Args) != 1 || !isStringConversion(v.Fun) {
			return "", false
		}
		return c.constString(v.Args[0])
	}
	return "", false
}

// isStringConversion reports whether fun is string or []byte used as a conversion.
func isStringConversion(fun ast.Expr) bool {
	switch t := fun.(type) {
	case *ast.Ident:
		return t.Name == "string"
	case *ast.ArrayType:
		id, ok := t.Elt.(*ast.Ident)
		return ok && t.Len == nil && (id.Name == "byte" || id.Name == "rune")
	}
	return false
}

// exprKey names an accumulator: an identifier or a selector chain, without & or *.
func exprKey(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		if x := exprKey(v.X); x != "" {
			return x + "." + v.Sel.Name
		}
	case *ast.UnaryExpr:
		if v.Op == token.AND {
			return exprKey(v.X)
		}
	case *ast.StarExpr:
		return exprKey(v.X)
	case *ast.ParenExpr:
		return exprKey(v.X)
	}
	return ""
}

// accumulate records one value added to an accumulator and reports a filter that has
// received both filter text and non-constant data.
func (c *fileCtx) accumulate(key string, value ast.Expr, pos token.Pos) {
	if key == "" {
		return
	}
	st := c.acc[key]
	if st == nil {
		st = &accState{}
		c.acc[key] = st
	}
	if s, ok := c.constString(value); ok {
		st.filter = st.filter || isFilterText(s)
	} else {
		st.dynamic = true
	}
	c.reportAccumulator(st, pos)
}

func (c *fileCtx) reportAccumulator(st *accState, pos token.Pos) {
	if st.filter && st.dynamic && !st.reported && !c.allowed(c.pol.LDAPAllowed) {
		st.reported = true
		c.add(pos, ruleLDAPFilter,
			"do not assemble LDAP filters piece by piece from text and values; use the escaping builders in internal/ldapx")
	}
}

// checkAssign tracks "x += value", and plain assignments of filter text or of an
// expression that reads x itself (x = x + value).
func (c *fileCtx) checkAssign(a *ast.AssignStmt) {
	if len(a.Lhs) != len(a.Rhs) {
		return
	}
	for i, lhs := range a.Lhs {
		id, ok := lhs.(*ast.Ident)
		if !ok {
			continue
		}
		rhs := a.Rhs[i]
		switch a.Tok { //nolint:exhaustive // only these assignment forms build strings
		case token.ADD_ASSIGN:
			c.accumulate(id.Name, rhs, a.Pos())
		case token.DEFINE, token.ASSIGN:
			c.checkPlainAssign(id.Name, rhs, a.Pos())
		}
	}
}

// checkPlainAssign records "x = filter text" and "x = <expression reading x>".
func (c *fileCtx) checkPlainAssign(name string, rhs ast.Expr, pos token.Pos) {
	if s, isConst := c.constString(rhs); isConst {
		if isFilterText(s) {
			c.accumulate(name, rhs, pos)
		}
		return
	}
	if mentions(rhs, name) {
		c.accumulate(name, rhs, pos)
	}
}

// mentions reports whether the expression reads the named identifier.
func mentions(e ast.Expr, name string) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			found = true
		}
		return !found
	})
	return found
}

// checkBuilderCall handles recv.WriteString(x), recv.Write(x) and append(slice, x...).
func (c *fileCtx) checkBuilderCall(call *ast.CallExpr) {
	switch fun := call.Fun.(type) {
	case *ast.SelectorExpr:
		c.checkReplacerUse(call, fun)
		c.checkTemplateParse(call, fun)
		if (fun.Sel.Name == "WriteString" || fun.Sel.Name == "Write") && len(call.Args) == 1 {
			c.accumulate(exprKey(fun.X), call.Args[0], call.Pos())
		}
	case *ast.Ident:
		if fun.Name == "append" && len(call.Args) > 1 && call.Ellipsis == token.NoPos {
			key := exprKey(call.Args[0])
			for _, arg := range call.Args[1:] {
				c.accumulate(key, arg, call.Pos())
			}
		}
	}
}

// checkStringsCall handles strings.Join over a slice literal, and strings.Replace and
// ReplaceAll on filter text.
func (c *fileCtx) checkStringsCall(call *ast.CallExpr, name string) {
	if c.allowed(c.pol.LDAPAllowed) {
		return
	}
	switch name {
	case "Join":
		c.checkJoin(call)
	case "Replace", "ReplaceAll":
		c.checkReplace(call, name)
	}
}

func (c *fileCtx) checkJoin(call *ast.CallExpr) {
	if len(call.Args) == 0 {
		return
	}
	lit, ok := call.Args[0].(*ast.CompositeLit)
	if !ok {
		return
	}
	st := &accState{}
	for _, el := range lit.Elts {
		if s, isConst := c.constString(el); isConst {
			st.filter = st.filter || isFilterText(s)
		} else {
			st.dynamic = true
		}
	}
	c.reportAccumulator(st, call.Pos())
}

func (c *fileCtx) checkReplace(call *ast.CallExpr, name string) {
	if len(call.Args) < 3 {
		return
	}
	if s, isConst := c.constString(call.Args[0]); !isConst || !isFilterText(s) {
		return
	}
	for _, arg := range call.Args[1:3] {
		if _, ok := c.constString(arg); !ok {
			c.add(call.Pos(), ruleLDAPFilter,
				"do not splice values into LDAP filter text with strings.%s; use the escaping builders in internal/ldapx", name)
			return
		}
	}
}

// isStringsFunc reports whether e is a call of strings.<name>.
func (c *fileCtx) isStringsFunc(e ast.Expr, name string) (*ast.CallExpr, bool) {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return nil, false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name || c.pkgOf(sel.X) != "strings" {
		return nil, false
	}
	return call, true
}

// replacerHasValues reports whether a strings.NewReplacer call takes any argument
// that is not a constant string.
func (c *fileCtx) replacerHasValues(call *ast.CallExpr) bool {
	for _, a := range call.Args {
		if _, ok := c.constString(a); !ok {
			return true
		}
	}
	return false
}

// trackReplacer remembers "r := strings.NewReplacer(values...)" so that r.Replace on
// filter text can be flagged.
func (c *fileCtx) trackReplacer(name string, rhs ast.Expr) {
	call, ok := c.isStringsFunc(rhs, "NewReplacer")
	if !ok || name == "_" {
		return
	}
	c.reps[name] = c.replacerHasValues(call)
}

// checkReplacerUse flags NewReplacer(values...).Replace(filter text) and r.Replace(filter text).
func (c *fileCtx) checkReplacerUse(call *ast.CallExpr, sel *ast.SelectorExpr) {
	if sel.Sel.Name != "Replace" || len(call.Args) != 1 || c.allowed(c.pol.LDAPAllowed) {
		return
	}
	text, ok := c.constString(call.Args[0])
	if !ok || !isFilterText(text) {
		return
	}
	withValues := false
	if inner, isNew := c.isStringsFunc(sel.X, "NewReplacer"); isNew {
		withValues = c.replacerHasValues(inner)
	} else if id, isIdent := sel.X.(*ast.Ident); isIdent {
		withValues = c.reps[id.Name]
	}
	if withValues {
		c.add(call.Pos(), ruleLDAPFilter,
			"do not splice values into LDAP filter text with strings.NewReplacer; use the escaping builders in internal/ldapx")
	}
}

// checkTemplateParse flags text/template and html/template sources that hold filter text.
func (c *fileCtx) checkTemplateParse(call *ast.CallExpr, sel *ast.SelectorExpr) {
	if sel.Sel.Name != "Parse" || len(call.Args) != 1 || c.allowed(c.pol.LDAPAllowed) {
		return
	}
	if !c.importsPath("text/template") && !c.importsPath("html/template") {
		return
	}
	if text, ok := c.constString(call.Args[0]); ok && isFilterText(text) {
		c.add(call.Pos(), ruleLDAPFilter,
			"do not build LDAP filters from a template; use the escaping builders in internal/ldapx")
	}
}

func (c *fileCtx) importsPath(p string) bool {
	for _, v := range c.imports {
		if v == p {
			return true
		}
	}
	return false
}

// checkClockRef flags a reference to time.Now, time.Since or time.Until outside the
// approved clock files: a call, a method value, an argument, or an assignment.
func (c *fileCtx) checkClockRef(pos token.Pos, name string) {
	if c.isTest || c.allowed(c.pol.ClockAllowed) {
		return
	}
	c.add(pos, ruleTimeNow, "inject a clock instead of using time.%s in logic", name)
}

// checkDotTime flags the bare names Now, Since and Until when package time was
// imported with a dot. Names declared in the file itself are not reported, and
// neither are field names and keys.
func (c *fileCtx) checkDotTime(id *ast.Ident) {
	if !c.dotTime || !clockFuncs[id.Name] || id.Obj != nil || c.skip[id] {
		return
	}
	c.checkClockRef(id.Pos(), id.Name)
}
