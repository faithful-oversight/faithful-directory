// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package intent

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"time"
)

// Status is an intent version's life-cycle state. It is metadata about the
// version; the content of a version never changes.
type Status string

// Statuses.
const (
	StatusDraft      Status = "draft"
	StatusActive     Status = "active"
	StatusSuperseded Status = "superseded"
)

// Effect values for Rule.Effect.
const (
	EffectPermit = "permit"
	EffectForbid = "forbid"
)

// Intent is a numbered, versioned policy statement.
type Intent struct {
	ID       string   `json:"id"`
	Version  int      `json:"version"`
	Sentence string   `json:"sentence"`
	Owner    string   `json:"owner"`
	Effects  []string `json:"effects"`
	Rules    []Rule   `json:"rules"`
	// Governs declares the actions and resource classes this intent claims
	// exclusive control of. Drift checking reports any observed grant of a
	// governed action on a governed resource that no permit rule allows (or
	// that a forbid rule covers), whoever holds it.
	Governs   []Scope   `json:"governs,omitempty"`
	CreatedAt time.Time `json:"created_at"`

	// Lifecycle metadata. Never read from JSON.
	Status     Status    `json:"-"`
	Author     string    `json:"-"`
	ApprovedBy string    `json:"-"`
	ApprovedAt time.Time `json:"-"`
}

// Scope names actions on a resource class (empty ResourceType: any class).
type Scope struct {
	Actions      []string `json:"actions"`
	ResourceType string   `json:"resource_type,omitempty"`
}

// Rule is the structured truth behind the sentence.
type Rule struct {
	// Effect is "permit" (the default) or "forbid".
	Effect string `json:"effect,omitempty"`
	// PrincipalRole compiles to "principal in Role::<role>".
	PrincipalRole string `json:"principal_role,omitempty"`
	// PrincipalType compiles to "principal is <Type>".
	PrincipalType string   `json:"principal_type,omitempty"`
	Actions       []string `json:"actions"`
	// ResourceType compiles to "resource is <Type>"; with ResourceID it
	// compiles to "resource == <Type>::<id>".
	ResourceType string `json:"resource_type,omitempty"`
	ResourceID   string `json:"resource_id,omitempty"`
	// Conditions all must hold (when). Unless holds the exceptions: the rule
	// does not apply when all Unless conditions hold.
	Conditions []Condition `json:"conditions,omitempty"`
	Unless     []Condition `json:"unless,omitempty"`
	// Approvals requires N approvals from the listed roles (permit only).
	Approvals *Approvals `json:"approvals,omitempty"`
	// MaxDuration is a Cedar duration such as "4h" or "1d12h" (permit only).
	MaxDuration         string `json:"max_duration,omitempty"`
	RequireVerification bool   `json:"require_verification,omitempty"`
	RequireStepUp       bool   `json:"require_step_up,omitempty"`
	RequireTicket       bool   `json:"require_ticket,omitempty"`
}

// Approvals is an approval requirement: at least Count approvals, counted only
// from approvers holding one of Roles, with every listed role represented.
type Approvals struct {
	Count int      `json:"count"`
	Roles []string `json:"roles,omitempty"`
}

// Comparison operators for Condition.Op. An empty Op means the attribute is a
// boolean used bare ("principal.breakGlass").
const (
	OpEq       = "=="
	OpNe       = "!="
	OpLt       = "<"
	OpLe       = "<="
	OpGt       = ">"
	OpGe       = ">="
	OpContains = "contains"
)

// Condition compares an attribute with a literal Value or with another
// attribute (Ref). Attributes are written "principal.x", "resource.x" or
// "context.x".
type Condition struct {
	Attribute string `json:"attribute"`
	Op        string `json:"op,omitempty"`
	Value     *Value `json:"value,omitempty"`
	Ref       string `json:"ref,omitempty"`
}

type valueKind uint8

const (
	kindString valueKind = iota + 1
	kindLong
	kindBool
)

// Value is a literal: a string, a 64-bit integer or a boolean.
type Value struct {
	kind valueKind
	s    string
	n    int64
	b    bool
}

// StringValue returns a string literal.
func StringValue(s string) Value { return Value{kind: kindString, s: s} }

// LongValue returns an integer literal.
func LongValue(n int64) Value { return Value{kind: kindLong, n: n} }

// BoolValue returns a boolean literal.
func BoolValue(b bool) Value { return Value{kind: kindBool, b: b} }

// MarshalJSON implements json.Marshaler.
func (v Value) MarshalJSON() ([]byte, error) {
	switch v.kind {
	case kindString:
		return json.Marshal(v.s)
	case kindLong:
		return []byte(strconv.FormatInt(v.n, 10)), nil
	case kindBool:
		return []byte(strconv.FormatBool(v.b)), nil
	}
	return nil, errors.New("intent: empty value")
}

// UnmarshalJSON implements json.Unmarshaler. Only JSON strings, integers and
// booleans are accepted; fractions, exponents, null, arrays and objects are
// rejected.
func (v *Value) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	switch {
	case len(data) > 0 && data[0] == '"':
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*v = StringValue(s)
	case bytes.Equal(data, []byte("true")):
		*v = BoolValue(true)
	case bytes.Equal(data, []byte("false")):
		*v = BoolValue(false)
	default:
		n, err := strconv.ParseInt(string(data), 10, 64)
		if err != nil {
			return errors.New("intent: value must be a string, an integer or a boolean")
		}
		*v = LongValue(n)
	}
	return nil
}

// IsLong reports whether v is an integer, returning it.
func (v Value) IsLong() (int64, bool) { return v.n, v.kind == kindLong }

func (v Value) valid() bool { return v.kind >= kindString && v.kind <= kindBool }

func (i *Intent) clone() *Intent {
	c := *i
	c.Effects = append([]string(nil), i.Effects...)
	c.Governs = cloneScopes(i.Governs)
	c.Rules = make([]Rule, len(i.Rules))
	for n, r := range i.Rules {
		c.Rules[n] = r.clone()
	}
	return &c
}

func (r Rule) clone() Rule {
	r.Actions = append([]string(nil), r.Actions...)
	r.Conditions = cloneConds(r.Conditions)
	r.Unless = cloneConds(r.Unless)
	if r.Approvals != nil {
		a := *r.Approvals
		a.Roles = append([]string(nil), a.Roles...)
		r.Approvals = &a
	}
	return r
}

func cloneConds(in []Condition) []Condition {
	if in == nil {
		return nil
	}
	out := make([]Condition, len(in))
	for i, c := range in {
		if c.Value != nil {
			v := *c.Value
			c.Value = &v
		}
		out[i] = c
	}
	return out
}

func cloneScopes(in []Scope) []Scope {
	if in == nil {
		return nil
	}
	out := make([]Scope, len(in))
	for i, sc := range in {
		sc.Actions = append([]string(nil), sc.Actions...)
		out[i] = sc
	}
	return out
}
