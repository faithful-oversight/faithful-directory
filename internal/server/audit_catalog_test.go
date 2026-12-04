// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/faithful-oversight/faithful-directory/internal/audit"
)

// catalogAction maps every audit action the server emits to its entry in the
// internal/audit catalog. internal/server does not import internal/audit; the
// ledger adapter (Phase 1) converts AuditEvent to audit.Event, and this table
// is the contract that conversion must keep. G3a-01.
var catalogAction = map[string]audit.Action{
	ActionConfigLoad:      audit.ActionServerConfigLoad,
	ActionStart:           audit.ActionServerStart,
	ActionStop:            audit.ActionServerStop,
	ActionPanic:           audit.ActionServerPanic,
	ActionTLSReload:       audit.ActionServerTLSReload,
	ActionAuthFailure:     audit.ActionAuthFailure,
	ActionRequestRejected: audit.ActionRequestRejected,
}

// emitted lists every (action, status) pair the server code produces. The
// catalog must allow each one.
var emitted = []struct{ action, status string }{
	{ActionConfigLoad, StatusSuccess},
	{ActionStart, StatusSuccess},
	{ActionStop, StatusSuccess},
	{ActionStop, StatusFailure},
	{ActionPanic, StatusFailure},
	{ActionTLSReload, StatusSuccess},
	{ActionTLSReload, StatusFailure},
	{ActionAuthFailure, StatusDenied},
	{ActionRequestRejected, StatusDenied},
}

// serverActionNames parses audit.go and returns the value of every exported
// Action* string constant, so a new constant cannot be added without this
// test noticing.
func serverActionNames(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "audit.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, sp := range gd.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, n := range vs.Names {
				if !strings.HasPrefix(n.Name, "Action") || !n.IsExported() || i >= len(vs.Values) {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					t.Fatalf("%s is not a string literal", n.Name)
				}
				v, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, v)
			}
		}
	}
	return out
}

func TestEveryServerActionIsInTheAuditCatalog(t *testing.T) {
	t.Parallel()
	names := serverActionNames(t)
	if len(names) != len(catalogAction) {
		t.Errorf("audit.go declares %d Action constants, catalogAction maps %d", len(names), len(catalogAction))
	}
	cat := audit.DefaultCatalog()
	for _, name := range names {
		want, ok := catalogAction[name]
		if !ok {
			t.Errorf("server action %q has no entry in catalogAction: add it, and to the audit catalog if it is missing there", name)
			continue
		}
		if string(want) != name {
			t.Errorf("server action %q maps to catalog action %q; the names must agree so the adapter can pass them through", name, want)
		}
		if _, ok := cat.Lookup(want); !ok {
			t.Errorf("server action %q (%q) is not in the audit catalog", name, want)
		}
		if !slices.Contains(cat.Actions(), want) {
			t.Errorf("catalog Actions() omits %q", want)
		}
	}
}

func TestEveryEmittedStatusIsAllowedByTheCatalog(t *testing.T) {
	t.Parallel()
	cat := audit.DefaultCatalog()
	statuses := map[string]audit.Status{
		StatusSuccess: audit.StatusSuccess, StatusFailure: audit.StatusFailure, StatusDenied: audit.StatusDenied,
	}
	for _, e := range emitted {
		spec, ok := cat.Lookup(catalogAction[e.action])
		if !ok {
			t.Errorf("%s: not in the catalog", e.action)
			continue
		}
		st, ok := statuses[e.status]
		if !ok {
			t.Errorf("server status %q has no audit.Status", e.status)
			continue
		}
		if allowed := spec.Rules.Statuses; len(allowed) > 0 && !slices.Contains(allowed, st) {
			t.Errorf("%s with status %s: the catalog allows only %v", e.action, e.status, allowed)
		}
	}
}

// The emitted table must itself stay complete: every action the server code
// can emit appears in it at least once.
func TestEmittedTableCoversEveryAction(t *testing.T) {
	t.Parallel()
	for _, name := range serverActionNames(t) {
		if !slices.ContainsFunc(emitted, func(e struct{ action, status string }) bool { return e.action == name }) {
			t.Errorf("action %q is missing from the emitted table", name)
		}
	}
}
