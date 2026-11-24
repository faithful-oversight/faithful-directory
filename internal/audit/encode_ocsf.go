// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"encoding/json"
	"fmt"
)

// Profile selects the field set of a destination encoding (spec section 6).
type Profile string

// Profiles.
const (
	// ProfileFull carries every field, losslessly.
	ProfileFull Profile = "full"
	// ProfileMinimal carries identifiers and outcomes but no names, messages,
	// reasons or change data, for third-party analytics destinations.
	ProfileMinimal Profile = "minimal"
)

// Valid reports whether p is a defined profile.
func (p Profile) Valid() bool { return p == ProfileFull || p == ProfileMinimal }

// OCSFVersion is the OCSF schema version the mapping targets.
//
// PENDING: ADR 0009 leaves the pinned version open. Check the class and
// activity numbers in the catalog against the version chosen.
const OCSFVersion = "1.3.0"

// ProductVendor and ProductName identify this product in encoded output.
const (
	ProductVendor = "Faithful Oversight"
	ProductName   = "Faithful Directory"
)

func ocsfCategory(classUID int) (int, string) {
	switch classUID / 1000 {
	case 3:
		return 3, "Identity & Access Management"
	case 6:
		return 6, "Application Activity"
	}
	return 0, "Uncategorized"
}

func ocsfStatus(s Status) (int, string) {
	switch s {
	case StatusSuccess:
		return 1, "Success"
	case StatusFailure, StatusDenied:
		return 2, "Failure"
	case StatusPending:
		return 99, "Other"
	}
	return 99, "Other"
}

func putIf(m map[string]any, key string, v any) {
	switch t := v.(type) {
	case string:
		if t == "" {
			return
		}
	case int:
		if t == 0 {
			return
		}
	case nil:
		return
	}
	m[key] = v
}

// EncodeOCSF renders e as one OCSF JSON object. Standard OCSF attributes are
// mapped at the top level, so OCSF consumers work without changes. Everything
// Faithful Directory-specific lives under "fd"; in the full profile "fd" is
// the complete fd.audit.v1 envelope, so nothing is lost. Output is
// deterministic: object keys are sorted.
func EncodeOCSF(e Event, profile Profile) ([]byte, error) {
	if !profile.Valid() {
		return nil, fmt.Errorf("audit: unknown profile %q", string(profile))
	}
	catUID, catName := ocsfCategory(e.ClassUID)
	statusID, statusName := ocsfStatus(e.Status)
	minimal := profile == ProfileMinimal
	if minimal {
		var err error
		if e, err = minimalView(e); err != nil {
			return nil, err
		}
	}

	meta := map[string]any{
		"version": OCSFVersion,
		"product": map[string]any{"name": ProductName, "vendor_name": ProductVendor, "version": e.Observer.Version},
		"uid":     e.EventID,
	}
	putIf(meta, "correlation_uid", e.Correlation.CorrelationUID)
	putIf(meta, "logged_time", e.ObservedTime.UnixMilli())

	out := map[string]any{
		"metadata":      meta,
		"category_uid":  catUID,
		"category_name": catName,
		"class_uid":     e.ClassUID,
		"class_name":    e.ClassName,
		"activity_id":   e.ActivityID,
		"activity_name": e.ActivityName,
		"type_uid":      e.ClassUID*100 + e.ActivityID,
		"type_name":     e.ClassName + ": " + e.ActivityName,
		"time":          e.Time.UnixMilli(),
		"severity_id":   e.SeverityID,
		"severity":      e.Severity,
		"status_id":     statusID,
		"status":        statusName,
	}
	putIf(out, "status_code", e.StatusCode)

	out["actor"] = ocsfActor(e, minimal)
	ocsfEndpoints(out, e, minimal)
	if e.DurationMS != nil {
		out["duration"] = *e.DurationMS
	}

	resources := make([]any, 0, len(e.Targets))
	for _, t := range e.Targets {
		r := map[string]any{"type": string(t.Type)}
		putIf(r, "uid", t.UID)
		if !minimal {
			putIf(r, "name", t.Name)
		}
		resources = append(resources, r)
	}
	out["resources"] = resources

	if minimal {
		out["fd"] = ocsfMinimalExtension(e)
	} else {
		out["message"] = e.Message
		putIf(out, "status_detail", e.StatusDetail)
		full, err := toGeneric(e)
		if err != nil {
			return nil, err
		}
		out["fd"] = full
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("audit: encoding OCSF: %w", err)
	}
	return raw, nil
}

func ocsfActor(e Event, minimal bool) map[string]any {
	user := map[string]any{"type": string(e.Actor.Type)}
	putIf(user, "uid", e.Actor.UID)
	if !minimal {
		putIf(user, "name", e.Actor.Name)
		putIf(user, "domain", e.Actor.Domain)
	}
	actor := map[string]any{"user": user}
	if !minimal && e.Actor.SessionUID != "" {
		actor["session"] = map[string]any{"uid": e.Actor.SessionUID}
	}
	return actor
}

// ocsfEndpoints adds src_endpoint and dst_endpoint when the event has them.
func ocsfEndpoints(out map[string]any, e Event, minimal bool) {
	if s := e.SrcEndpoint; s != nil {
		src := map[string]any{}
		putIf(src, "ip", s.IP)
		putIf(src, "port", s.Port)
		if !minimal {
			putIf(src, "hostname", s.Hostname)
			putIf(src, "uid", s.DeviceID)
		}
		out["src_endpoint"] = src
	}
	if d := e.DstEndpoint; d != nil {
		dst := map[string]any{}
		putIf(dst, "ip", d.IP)
		putIf(dst, "svc_name", d.Service)
		if !minimal {
			putIf(dst, "hostname", d.Hostname)
		}
		out["dst_endpoint"] = dst
	}
}

func ocsfMinimalExtension(e Event) map[string]any {
	targets := make([]any, 0, len(e.Targets))
	for _, t := range e.Targets {
		m := map[string]any{"type": string(t.Type)}
		putIf(m, "uid", t.UID)
		if len(t.Classification) > 0 {
			cl := make([]any, len(t.Classification))
			for i, c := range t.Classification {
				cl[i] = string(c)
			}
			m["classification"] = cl
		}
		targets = append(targets, m)
	}
	ids := make([]any, len(e.Compliance))
	for i, c := range e.Compliance {
		ids[i] = c
	}
	fd := map[string]any{
		"schema":        e.Schema,
		"event_id":      e.EventID,
		"action":        string(e.Action),
		"decision":      string(e.Authorization.Decision),
		fieldTargets:    targets,
		"compliance":    ids,
		"integrity":     map[string]any{"seq": e.Integrity.Seq, "hash": e.Integrity.Hash},
		"pseudonymized": e.Privacy.Pseudonymized,
	}
	putIf(fd, "tier", e.Actor.Tier)
	return fd
}
