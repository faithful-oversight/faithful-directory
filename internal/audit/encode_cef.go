// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"fmt"
	"strconv"
	"strings"
)

// CEFEscapeHeader escapes a CEF header field: backslash becomes \\, pipe
// becomes \|. Carriage returns, line feeds, other control characters (C0 and
// C1) and the Unicode line and paragraph separators become a single space, because a header must stay on one line.
func CEFEscapeHeader(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '|':
			b.WriteString(`\|`)
		case isBreakRune(r):
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// CEFEscapeExtension escapes a CEF extension value: backslash becomes \\,
// equals becomes \=, line feed becomes the two characters \n and carriage
// return becomes \r. Other control characters become a space. A pipe needs no
// escape in the extension (ArcSight CEF specification), so none is added.
func CEFEscapeExtension(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '=':
			b.WriteString(`\=`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case isBreakRune(r):
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// cefSeverity maps OCSF severity (1-5) to CEF's 0-10 scale.
func cefSeverity(id int) int {
	switch id {
	case SeverityInformational:
		return 1
	case SeverityLow:
		return 3
	case SeverityMedium:
		return 5
	case SeverityHigh:
		return 7
	case SeverityCritical:
		return 10
	}
	return 0
}

type cefExt struct{ key, val string }

type cefExts []cefExt

func (x *cefExts) add(key, val string) {
	if val != "" {
		*x = append(*x, cefExt{key, val})
	}
}

// addTargets adds the first target's identity and the types of all targets.
func (x *cefExts) addTargets(targets []Target, minimal bool) {
	if len(targets) == 0 {
		return
	}
	t := targets[0]
	if !minimal {
		x.add("duser", t.Name)
	}
	x.add("duid", t.UID)
	types := make([]string, len(targets))
	for i, t := range targets {
		types[i] = string(t.Type)
	}
	x.add("cs6Label", "targetTypes")
	x.add("cs6", strings.Join(types, ","))
}

// addEndpoints adds the source endpoint and the remote system.
func (x *cefExts) addEndpoints(e Event, minimal bool) {
	if s := e.SrcEndpoint; s != nil {
		x.add("src", s.IP)
		if s.Port != 0 {
			x.add("spt", strconv.Itoa(s.Port))
		}
		if !minimal {
			x.add("shost", s.Hostname)
			x.add("requestClientApplication", s.UserAgent)
		}
	}
	if d := e.DstEndpoint; d != nil {
		x.add("dst", d.IP)
		if !minimal {
			x.add("dhost", d.Hostname)
		}
		x.add("destinationServiceName", d.Service)
	}
}

// addMetrics adds byte counts and the duration.
func (x *cefExts) addMetrics(e Event) {
	if e.BytesIn != nil {
		x.add("in", strconv.FormatInt(*e.BytesIn, 10))
	}
	if e.BytesOut != nil {
		x.add("out", strconv.FormatInt(*e.BytesOut, 10))
	}
	if e.DurationMS != nil {
		x.add("cn2Label", "durationMs")
		x.add("cn2", strconv.FormatInt(*e.DurationMS, 10))
	}
}

// addContext adds correlation, intent, compliance, decision and ledger position.
func (x *cefExts) addContext(e Event) {
	x.add("cs1Label", "correlation")
	x.add("cs1", e.Correlation.CorrelationUID)
	x.add("cs2Label", "intent")
	x.add("cs2", e.Authorization.IntentID)
	x.add("cs3Label", "compliance")
	x.add("cs3", strings.Join(e.Compliance, ","))
	x.add("cs4Label", "decision")
	x.add("cs4", string(e.Authorization.Decision))
	x.add("cs5Label", "ledgerHash")
	x.add("cs5", e.Integrity.Hash)
	if e.Integrity.Seq > 0 {
		x.add("cn1Label", "ledgerSeq")
		x.add("cn1", strconv.FormatUint(e.Integrity.Seq, 10))
	}
}

// EncodeCEF renders e as one CEF line (no trailing newline):
//
//	CEF:0|vendor|product|version|signature id|name|severity|extension
//
// The signature id is the action and the name is its catalog title.
// Extension keys: rt (event time, ms), externalId (event_id), act (action),
// outcome (status), reason (status_detail), msg (message), suser and suid
// (actor name and uid), duser and duid (first target), src and spt and shost
// (source endpoint), requestClientApplication (user agent), dst and dhost and
// destinationServiceName (remote system), in and out (bytes), cs1 correlation,
// cs2 intent, cs3 compliance controls, cs4 decision, cs5 ledger hash, cs6
// target types, cn1 ledger sequence, cn2 duration in milliseconds. The minimal profile omits msg, reason,
// names, host names and user agents.
func EncodeCEF(e Event, profile Profile) (string, error) {
	if !profile.Valid() {
		return "", fmt.Errorf("audit: unknown profile %q", string(profile))
	}
	minimal := profile == ProfileMinimal
	if minimal {
		var err error
		if e, err = minimalView(e); err != nil {
			return "", err
		}
	}
	name := string(e.Action)
	if spec, ok := DefaultCatalog().Lookup(e.Action); ok {
		name = spec.Title
	}
	var x cefExts
	x.add("rt", strconv.FormatInt(e.Time.UnixMilli(), 10))
	x.add("externalId", e.EventID)
	x.add("act", string(e.Action))
	x.add("outcome", string(e.Status))
	if !minimal {
		x.add("reason", e.StatusDetail)
		x.add("msg", e.Message)
		x.add("suser", e.Actor.Name)
	}
	x.add("suid", e.Actor.UID)
	x.addTargets(e.Targets, minimal)
	x.addEndpoints(e, minimal)
	x.addMetrics(e)
	x.addContext(e)

	var ext strings.Builder
	for i, kv := range x {
		if i > 0 {
			ext.WriteByte(' ')
		}
		ext.WriteString(kv.key)
		ext.WriteByte('=')
		ext.WriteString(CEFEscapeExtension(kv.val))
	}
	return fmt.Sprintf("CEF:0|%s|%s|%s|%s|%s|%d|%s",
		CEFEscapeHeader(ProductVendor), CEFEscapeHeader(ProductName), CEFEscapeHeader(e.Observer.Version),
		CEFEscapeHeader(string(e.Action)), CEFEscapeHeader(name), cefSeverity(e.SeverityID), ext.String()), nil
}
