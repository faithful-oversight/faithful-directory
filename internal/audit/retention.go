// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"fmt"
	"slices"
	"time"
)

// RetentionProfile names a retention schedule (spec section 5). A customer
// subject to only some frameworks picks the shortest profile that covers them.
type RetentionProfile string

// Retention profiles. RetentionMax is the default.
const (
	RetentionMax         RetentionProfile = "max"
	RetentionPCI         RetentionProfile = "pci"
	RetentionHIPAA       RetentionProfile = "hipaa"
	RetentionNYDFS       RetentionProfile = "nydfs"
	RetentionCJIS        RetentionProfile = "cjis"
	RetentionGDPRMinimal RetentionProfile = "gdpr-minimal"
)

// Period is a span of calendar time. It is not a time.Duration because "13
// months" and "7 years" are calendar quantities: Until applies them with
// time.AddDate.
type Period struct{ Years, Months, Days int }

// Until returns t plus the period.
func (p Period) Until(t time.Time) time.Time { return t.AddDate(p.Years, p.Months, p.Days) }

// Less reports whether p is shorter than q, measured from the reference time
// (calendar lengths vary, so the comparison needs a date).
func (p Period) Less(q Period, from time.Time) bool { return p.Until(from).Before(q.Until(from)) }

// IsZero reports whether the period is empty.
func (p Period) IsZero() bool { return p == Period{} }

// PrivacyRequestMinimum is the least time privacy.request.* events are kept
// under every profile (CPPA regulations 11 CCR 7101, 24 months).
var PrivacyRequestMinimum = Period{Months: 24}

// RetentionSchedule says how long an event stays in each tier, counted from
// the event time. Online is searchable at once (PCI: three months, so 93 days
// rather than 90), Nearline is the end of online-or-nearline storage, and
// Archive is the end of write-once archive storage, when the event may be
// purged.
type RetentionSchedule struct {
	Profile  RetentionProfile
	Online   Period
	Nearline Period
	Archive  Period
	// PseudonymizeAfter is when archived personal data should be replaced by
	// tokens (the chain still verifies). Zero means never automatically.
	PseudonymizeAfter Period
}

// PENDING VERIFICATION: the periods below follow docs/compliance/
// audit-logging-requirements.md section 6, which marks several sources as
// unverified (HIPAA raw-log scope, NYDFS 500.6(b), CPPA 7122(g)). They are
// defaults for the customer's own legal or compliance owner to confirm, and
// the data lives in this one table so a correction touches nothing else.
var retentionSchedules = []RetentionSchedule{
	{Profile: RetentionMax, Online: Period{Days: 93}, Nearline: Period{Months: 13}, Archive: Period{Years: 7}, PseudonymizeAfter: Period{Months: 13}},
	{Profile: RetentionPCI, Online: Period{Days: 93}, Nearline: Period{Months: 12}, Archive: Period{Months: 12}},
	{Profile: RetentionHIPAA, Online: Period{Days: 93}, Nearline: Period{Months: 13}, Archive: Period{Years: 6}},
	{Profile: RetentionNYDFS, Online: Period{Days: 93}, Nearline: Period{Months: 13}, Archive: Period{Years: 5}},
	{Profile: RetentionCJIS, Online: Period{Days: 93}, Nearline: Period{Months: 12}, Archive: Period{Months: 12}},
	{Profile: RetentionGDPRMinimal, Online: Period{Days: 93}, Nearline: Period{Months: 12}, Archive: Period{Months: 12}, PseudonymizeAfter: Period{Days: 93}},
}

// RetentionProfiles lists the profile names, default first.
func RetentionProfiles() []RetentionProfile {
	out := make([]RetentionProfile, len(retentionSchedules))
	for i, s := range retentionSchedules {
		out[i] = s.Profile
	}
	return out
}

// Valid reports whether p names a profile.
func (p RetentionProfile) Valid() bool {
	return slices.ContainsFunc(retentionSchedules, func(s RetentionSchedule) bool { return s.Profile == p })
}

// LookupRetention returns the schedule for a profile. An empty name means RetentionMax.
func LookupRetention(p RetentionProfile) (RetentionSchedule, error) {
	if p == "" {
		p = RetentionMax
	}
	for _, s := range retentionSchedules {
		if s.Profile == p {
			return s, nil
		}
	}
	return RetentionSchedule{}, fmt.Errorf("audit: unknown retention profile %q", string(p))
}

// RetentionDecision is what a schedule means for one event.
type RetentionDecision struct {
	Profile       RetentionProfile
	OnlineUntil   time.Time
	NearlineUntil time.Time
	// PurgeAfter is the earliest time the event may be purged. It is the zero
	// time when Held is true: such an event is never purged.
	PurgeAfter time.Time
	// PseudonymizeAfter is the zero time when the profile does not call for it.
	PseudonymizeAfter time.Time
	// Held is true for an event under legal hold.
	Held bool
	// PrivacyRequest is true when the 24-month floor applied.
	PrivacyRequest bool
}

// CanPurge reports whether the event may be purged at now: never while held,
// and not before PurgeAfter.
func (d RetentionDecision) CanPurge(now time.Time) bool {
	return !d.Held && !d.PurgeAfter.IsZero() && !now.Before(d.PurgeAfter)
}

// Resolve applies the schedule to an event. The event time anchors every
// period. A privacy request event (retention class privacy_request, or one
// that carries a privacy_request record) is kept at least 24 months in the
// archive whatever the profile says, and an event under legal hold is never
// purged.
func (s RetentionSchedule) Resolve(e Event) RetentionDecision {
	t := e.Time
	d := RetentionDecision{
		Profile: s.Profile, OnlineUntil: s.Online.Until(t), NearlineUntil: s.Nearline.Until(t),
		PurgeAfter: s.Archive.Until(t),
	}
	if !s.PseudonymizeAfter.IsZero() {
		d.PseudonymizeAfter = s.PseudonymizeAfter.Until(t)
	}
	if e.Privacy.RetentionClass == retPrivacy || e.PrivacyRequest != nil {
		d.PrivacyRequest = true
		if floor := PrivacyRequestMinimum.Until(t); floor.After(d.PurgeAfter) {
			d.PurgeAfter = floor
		}
	}
	if e.Privacy.LegalHold {
		d.Held, d.PurgeAfter = true, time.Time{}
	}
	return d
}

// ResolveRetention is LookupRetention followed by Resolve.
func ResolveRetention(p RetentionProfile, e Event) (RetentionDecision, error) {
	s, err := LookupRetention(p)
	if err != nil {
		return RetentionDecision{}, err
	}
	return s.Resolve(e), nil
}
