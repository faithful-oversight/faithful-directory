// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"fmt"
	"strconv"
	"strings"
)

// LEEFDelimiter is the attribute delimiter EncodeLEEF uses and declares in the
// header. It is the tab character, which is the LEEF 2.0 default. A tab
// cannot appear in a value, because LEEFSanitizeValue turns it into a space.
const LEEFDelimiter = '\t'

// leefDelimiterField is how the header declares LEEFDelimiter. LEEF 2.0
// accepts a literal character or "x" followed by 1 to 4 hex digits; the hex
// form survives log shippers that trim whitespace, which a literal tab does
// not.
const leefDelimiterField = "x09"

// isBreakRune reports whether r could end or split a log record, or make two
// different strings look the same (shared by the CEF and LEEF encoders): C0
// and C1 controls (this includes CR, LF, tab and NEL), DEL, the Unicode line
// and paragraph separators, the bidirectional controls, and invisible format
// characters (zero-width, soft hyphen, byte order mark, tags). The encoders
// write a space for each.
func isBreakRune(r rune) bool {
	return r < 0x20 || (r >= 0x7f && r <= 0x9f) || isSpoofingRune(r) || isInvisibleRune(r)
}

// LEEFEscapeHeader escapes one LEEF header field. LEEF 2.0 does not define
// header escaping, so this follows the convention shared with CEF that
// parsers apply: backslash becomes \\ and pipe becomes \|. Control characters
// and line separators become a single space, so a header always stays on one
// line. Invalid UTF-8 becomes U+FFFD.
func LEEFEscapeHeader(s string) string {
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

// LEEFSanitizeValue makes s safe to use as an attribute value when the
// attribute delimiter is delim. LEEF 2.0 has no escape sequence for values,
// so unlike CEF this cannot be reversed: the delimiter, control characters and
// line separators each become a single space. Backslash, equals and pipe pass
// through unchanged, because they are not special inside the attribute part
// (a reader splits on the delimiter, then on the first equals sign). Invalid
// UTF-8 becomes U+FFFD.
func LEEFSanitizeValue(s string, delim rune) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == delim || isBreakRune(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// leefExts collects attributes in a fixed order, skipping empty values.
type leefExts []cefExt

func (x *leefExts) add(key, val string) {
	if val != "" {
		*x = append(*x, cefExt{key, val})
	}
}

func (x *leefExts) addInt(key string, v *int64) {
	if v != nil {
		x.add(key, strconv.FormatInt(*v, 10))
	}
}

// addActor adds who acted and which action ran with what outcome.
func (x *leefExts) addActor(e Event, minimal bool) {
	x.add("devTime", strconv.FormatInt(e.Time.UnixMilli(), 10))
	x.add("eventUid", e.EventID)
	x.add("action", string(e.Action))
	x.add("outcome", string(e.Status))
	if !minimal {
		x.add("reason", e.StatusDetail)
		x.add("msg", e.Message)
		x.add("usrName", e.Actor.Name)
	}
	x.add("actorUid", e.Actor.UID)
}

// addTargets adds the first target's identity and the types of all targets.
func (x *leefExts) addTargets(targets []Target, minimal bool) {
	if len(targets) == 0 {
		return
	}
	if !minimal {
		x.add("targetName", targets[0].Name)
	}
	x.add("targetUid", targets[0].UID)
	types := make([]string, len(targets))
	for i, t := range targets {
		types[i] = string(t.Type)
	}
	x.add("targetTypes", strings.Join(types, ","))
}

// addEndpoints adds the source endpoint and the remote system.
func (x *leefExts) addEndpoints(e Event, minimal bool) {
	if s := e.SrcEndpoint; s != nil {
		x.add("src", s.IP)
		if s.Port != 0 {
			x.add("srcPort", strconv.Itoa(s.Port))
		}
		if !minimal {
			x.add("srcHost", s.Hostname)
			x.add("userAgent", s.UserAgent)
		}
	}
	if d := e.DstEndpoint; d != nil {
		x.add("dst", d.IP)
		if !minimal {
			x.add("dstHost", d.Hostname)
		}
		x.add("dstService", d.Service)
	}
}

// addContext adds metrics, correlation, intent, compliance, decision and
// ledger position.
func (x *leefExts) addContext(e Event) {
	x.addInt("bytesIn", e.BytesIn)
	x.addInt("bytesOut", e.BytesOut)
	x.addInt("durationMs", e.DurationMS)
	x.add("correlation", e.Correlation.CorrelationUID)
	x.add("intent", e.Authorization.IntentID)
	x.add("compliance", strings.Join(e.Compliance, ","))
	x.add("decision", string(e.Authorization.Decision))
	x.add("ledgerHash", e.Integrity.Hash)
	if e.Integrity.Seq > 0 {
		x.add("ledgerSeq", strconv.FormatUint(e.Integrity.Seq, 10))
	}
}

// EncodeLEEF renders e as one LEEF 2.0 line (no trailing newline):
//
//	LEEF:2.0|vendor|product|version|event id|x09|attribute<TAB>attribute...
//
// The event id is the action. The header declares the tab delimiter in hex.
// Attributes use the predefined LEEF names where one exists: devTime (event
// time, epoch milliseconds), sev (1 to 10, the same scale as CEF), cat (the
// catalog group), src and srcPort, dst, usrName (actor name). Faithful
// Directory attributes: eventUid, action, outcome, reason, msg, actorUid,
// targetName, targetUid, targetTypes, srcHost, userAgent, dstHost, dstService,
// bytesIn, bytesOut, durationMs, correlation, intent, compliance, decision,
// ledgerHash and ledgerSeq. The minimal profile omits msg, reason, names, host
// names and user agents.
//
// Values are sanitized with LEEFSanitizeValue, which is lossy by necessity
// (LEEF has no value escaping); consumers that need exact values should read
// the OCSF form.
func EncodeLEEF(e Event, profile Profile) (string, error) {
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
	var x leefExts
	x.add("sev", strconv.Itoa(cefSeverity(e.SeverityID)))
	if spec, ok := DefaultCatalog().Lookup(e.Action); ok {
		x.add("cat", spec.Group)
	}
	x.addActor(e, minimal)
	x.addTargets(e.Targets, minimal)
	x.addEndpoints(e, minimal)
	x.addContext(e)

	var attrs strings.Builder
	for i, kv := range x {
		if i > 0 {
			attrs.WriteRune(LEEFDelimiter)
		}
		attrs.WriteString(kv.key)
		attrs.WriteByte('=')
		attrs.WriteString(LEEFSanitizeValue(kv.val, LEEFDelimiter))
	}
	return fmt.Sprintf("LEEF:2.0|%s|%s|%s|%s|%s|%s",
		LEEFEscapeHeader(ProductVendor), LEEFEscapeHeader(ProductName), LEEFEscapeHeader(e.Observer.Version),
		LEEFEscapeHeader(string(e.Action)), leefDelimiterField, attrs.String()), nil
}
