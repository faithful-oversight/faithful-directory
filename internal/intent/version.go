// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package intent

import (
	"reflect"
	"sync"
	"time"
)

// Changes describes an edit to an intent. Nil fields are left as they were.
type Changes struct {
	Sentence *string
	Owner    *string
	Effects  *[]string
	Rules    *[]Rule
	Governs  *[]Scope
}

func checkActor(field, who string) error {
	if who == "" {
		return ErrActorRequired
	}
	if err := text(field, who, maxOwner, true); err != nil {
		return ErrActorRequired
	}
	return nil
}

// NewIntent creates version 1 of a new intent as a Draft authored by author.
func NewIntent(in Intent, author string, now time.Time) (*Intent, error) {
	if err := checkActor("author", author); err != nil {
		return nil, err
	}
	c := in.clone()
	c.Version, c.CreatedAt = 1, now
	c.Status, c.Author, c.ApprovedBy, c.ApprovedAt = StatusDraft, author, "", time.Time{}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// NewVersion returns the next version of prev with the changes applied, as a
// Draft. It does not touch prev, and the draft is not Active until someone
// other than author approves it. A version identical in content to prev is
// refused with ErrNoChange.
func NewVersion(prev *Intent, ch Changes, author string, now time.Time) (*Intent, error) {
	if err := checkActor("author", author); err != nil {
		return nil, err
	}
	next := prev.clone()
	if ch.Sentence != nil {
		next.Sentence = *ch.Sentence
	}
	if ch.Owner != nil {
		next.Owner = *ch.Owner
	}
	if ch.Effects != nil {
		next.Effects = append([]string(nil), (*ch.Effects)...)
	}
	if ch.Rules != nil {
		next.Rules = make([]Rule, len(*ch.Rules))
		for i, r := range *ch.Rules {
			next.Rules[i] = r.clone()
		}
	}
	if ch.Governs != nil {
		next.Governs = cloneScopes(*ch.Governs)
	}
	next.Version = prev.Version + 1
	next.CreatedAt = now
	next.Status, next.Author, next.ApprovedBy, next.ApprovedAt = StatusDraft, author, "", time.Time{}
	if err := next.Validate(); err != nil {
		return nil, err
	}
	if sameContent(prev, next) {
		return nil, ErrNoChange
	}
	return next, nil
}

func sameContent(a, b *Intent) bool {
	return a.Sentence == b.Sentence && a.Owner == b.Owner && reflect.DeepEqual(normScopes(a.Governs), normScopes(b.Governs)) &&
		reflect.DeepEqual(nilToEmpty(a.Effects), nilToEmpty(b.Effects)) &&
		reflect.DeepEqual(normRules(a.Rules), normRules(b.Rules))
}

func nilToEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func normRules(rs []Rule) []Rule {
	out := make([]Rule, len(rs))
	for i, r := range rs {
		r = r.clone()
		if r.Effect == "" {
			r.Effect = EffectPermit
		}
		out[i] = r
	}
	return out
}

// Approve activates a draft. The approver must not be the draft's author. The
// caller is responsible for superseding the previously active version; History
// does both together.
func (i *Intent) Approve(approver string, now time.Time) error {
	if err := checkActor("approver", approver); err != nil {
		return err
	}
	if i.Status != StatusDraft {
		return ErrNotDraft
	}
	if approver == i.Author {
		return ErrSelfApproval
	}
	i.Status, i.ApprovedBy, i.ApprovedAt = StatusActive, approver, now
	return nil
}

// History is the append-only list of versions of one intent. Content never
// changes after a version is appended; only its Status moves (draft to
// active to superseded). All accessors return copies.
type History struct {
	mu       sync.Mutex
	versions []*Intent
}

// NewHistory starts a history with a first Draft (see NewIntent).
func NewHistory(first *Intent) (*History, error) {
	if first == nil || first.Version != 1 || first.Status != StatusDraft || first.Author == "" {
		return nil, invalid("history", "must start from a version 1 draft with an author")
	}
	if err := first.Validate(); err != nil {
		return nil, err
	}
	return &History{versions: []*Intent{first.clone()}}, nil
}

// Propose appends a new Draft version built from the latest version. Only one
// draft may await review at a time (ErrDraftPending).
func (h *History) Propose(ch Changes, author string, now time.Time) (*Intent, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	latest := h.versions[len(h.versions)-1]
	if latest.Status == StatusDraft {
		return nil, ErrDraftPending
	}
	next, err := NewVersion(latest, ch, author, now)
	if err != nil {
		return nil, err
	}
	h.versions = append(h.versions, next)
	return next.clone(), nil
}

// Approve activates the given version (which must be a draft) on behalf of
// someone other than its author, and supersedes the previously active version.
func (h *History) Approve(version int, approver string, now time.Time) (*Intent, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if version < 1 || version > len(h.versions) {
		return nil, ErrNotFound
	}
	target := h.versions[version-1]
	if err := target.Approve(approver, now); err != nil {
		return nil, err
	}
	for _, v := range h.versions {
		if v != target && v.Status == StatusActive {
			v.Status = StatusSuperseded
		}
	}
	return target.clone(), nil
}

// Versions returns copies of every version, oldest first.
func (h *History) Versions() []*Intent {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*Intent, len(h.versions))
	for i, v := range h.versions {
		out[i] = v.clone()
	}
	return out
}

// Active returns the currently active version, if any.
func (h *History) Active() (*Intent, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, v := range h.versions {
		if v.Status == StatusActive {
			return v.clone(), true
		}
	}
	return nil, false
}

func normScopes(in []Scope) []Scope {
	if len(in) == 0 {
		return []Scope{}
	}
	return in
}
