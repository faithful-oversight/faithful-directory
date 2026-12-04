// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

// legacyActivityIDs lists, per action, the OCSF activity numbers that earlier
// builds of the catalog wrote into fd.audit.v1 events and that the pinned OCSF
// schema (OCSFVersion) assigns differently. The class number and the activity
// caption of these entries were already right; only the activity number was
// wrong.
//
// A sealed event hashes class_uid and activity_id, so these records can never
// be rewritten. They stay valid and verifiable as they are:
//
//   - Verify checks hashes, links and signatures and never compares the OCSF
//     fields with the catalog, so it accepts them without any exception.
//   - ValidateSealed accepts the listed number for the listed action, through
//     legacyActivityID. Validate, used on the write path, does not: every new
//     event carries the current mapping.
//   - The OCSF export re-projects from the action (see EncodeOCSF), so the
//     exported class, activity and type numbers are correct even for a record
//     sealed under the old mapping. The record's own stored numbers remain
//     visible in the full profile under unmapped.fd.
//
// The table is closed: it records a past mistake and never grows. A future
// correction after a release needs its own entry here and a CHANGELOG line.
var legacyActivityIDs = map[Action]int{
	ActionUserDisable:        3,
	ActionUserDelete:         8,
	ActionUserPasswordReset:  5,
	ActionUserPasswordSet:    4,
	ActionUserPasswordChange: 4,
	ActionUserMFAEnroll:      6,
	ActionUserMFARemove:      7,
	ActionGroupCreate:        5,
	ActionGroupDelete:        6,
}

// legacyActivityID reports whether id is the superseded activity number for a.
func legacyActivityID(a Action, id int) bool {
	old, ok := legacyActivityIDs[a]
	return ok && old == id
}
