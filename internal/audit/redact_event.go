// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"fmt"
	"sort"
	"strings"
)

// maxRedactions bounds privacy.redactions. Past it the list ends with one
// entry of kind "overflow" at path "$".
const maxRedactions = 1024

// freeTextPaths are the prose fields: the only ones the password-phrase
// heuristic applies to. Every other string (distinguished names, group,
// host and account names, user principal names, identifiers, change values)
// is identity-shaped, and only high-confidence patterns may rewrite it.
var freeTextPaths = map[string]struct{}{
	"message": {}, "status_detail": {}, "authorization.justification": {},
}

// redactEvent replaces secrets found in any string of e (and in the member
// names of change values) with "[REDACTED:<kind>]" and records each
// replacement in privacy.redactions. It returns e unchanged when nothing
// matched. It never fails an event because of its content: that is the
// point. Whatever it cannot rewrite is caught by Validate.
func redactEvent(e Event) (Event, error) {
	g, err := toGeneric(e)
	if err != nil {
		return Event{}, fmt.Errorf("%w: %w", ErrInvalidEvent, err)
	}
	root, ok := g.(map[string]any)
	if !ok {
		return Event{}, fmt.Errorf("%w: event is not an object", ErrInvalidEvent)
	}
	r := &treeRedactor{found: map[Redaction]struct{}{}}
	root = r.object(root, "", false)
	if len(r.found) == 0 {
		return e, nil
	}
	for _, old := range e.Privacy.Redactions {
		r.found[old] = struct{}{}
	}
	list := make([]Redaction, 0, len(r.found))
	for f := range r.found {
		list = append(list, f)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Path != list[j].Path {
			return list[i].Path < list[j].Path
		}
		return list[i].Kind < list[j].Kind
	})
	if len(list) > maxRedactions {
		list = append(list[:maxRedactions-1], Redaction{Path: "$", Kind: kindOverflow})
	}
	out := make([]any, len(list))
	for i, f := range list {
		out[i] = map[string]any{"path": f.Path, "kind": f.Kind}
	}
	priv, _ := root["privacy"].(map[string]any)
	if priv == nil {
		priv = map[string]any{}
		root["privacy"] = priv
	}
	priv["redactions"] = out
	raw, err := marshalRecord(root)
	if err != nil {
		return Event{}, fmt.Errorf("%w: %w", ErrInvalidEvent, err)
	}
	n, err := ParseEvent(raw)
	if err != nil {
		return Event{}, fmt.Errorf("%w: the event does not survive a write and read: %w", ErrInvalidEvent, err)
	}
	return n, nil
}

type treeRedactor struct {
	found map[Redaction]struct{}
}

func (r *treeRedactor) note(path string, kinds []string) {
	for _, k := range kinds {
		r.found[Redaction{Path: path, Kind: k}] = struct{}{}
	}
}

// value walks one node. frozen is set inside a change's before or after
// value: paths stop there so no member name reaches privacy.redactions.
func (r *treeRedactor) value(v any, path string, frozen bool) any {
	switch t := v.(type) {
	case string:
		_, free := freeTextPaths[path]
		out, kinds := RedactString(t, free && !frozen)
		r.note(path, kinds)
		return out
	case []any:
		out := make([]any, len(t))
		for i, el := range t {
			p := path
			if !frozen {
				p = indexPath(path, i)
			}
			out[i] = r.value(el, p, frozen)
		}
		return out
	case map[string]any:
		return r.object(t, path, frozen)
	}
	return v
}

func (r *treeRedactor) object(m map[string]any, path string, frozen bool) map[string]any {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]any, len(m))
	for _, k := range keys {
		val := m[k]
		if path == "privacy" && k == "redactions" {
			out[k] = val // the record of redactions is not itself scanned
			continue
		}
		childFrozen := frozen || (isChangeElement(path) && (k == "before" || k == "after"))
		childPath := path
		if !frozen {
			childPath = joinPath(path, k)
		}
		nk, kinds := RedactString(k, false)
		r.note(path, kinds)
		if len(kinds) > 0 {
			nk = uniqueKey(out, nk)
		}
		if s, ok := val.(string); ok && frozen && s != "" && !isRedactionMarker(s) && memberKeyRe.MatchString(k) {
			r.note(path, []string{kindSecretMember})
			out[nk] = "[" + redactedPrefix + kindSecretMember + "]"
			continue
		}
		out[nk] = r.value(val, childPath, childFrozen)
	}
	return out
}

// isChangeElement reports a path of the form changes[N].
func isChangeElement(path string) bool {
	return strings.HasPrefix(path, "changes[") && strings.HasSuffix(path, "]") && !strings.Contains(path, ".")
}

// uniqueKey returns k, or k with a numeric suffix if m already holds it.
func uniqueKey(m map[string]any, k string) string {
	if _, taken := m[k]; !taken {
		return k
	}
	for i := 2; ; i++ {
		c := k + "#" + itoa(i)
		if _, taken := m[c]; !taken {
			return c
		}
	}
}
