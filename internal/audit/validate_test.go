// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

type mutation struct {
	name string
	// applies decides, from the spec, whether this mutation is meaningful.
	applies func(ActionSpec, Event) bool
	mutate  func(*Event, ActionSpec)
	// path is the expected prefix of at least one reported problem.
	path string
}

func always(ActionSpec, Event) bool { return true }

func nonSecretTargetTypeOutside(s ActionSpec) (TargetType, bool) {
	if len(s.Rules.TargetTypes) == 0 {
		return "", false
	}
	for _, c := range allTargetTypes {
		in := false
		for _, v := range s.Rules.TargetTypes {
			in = in || v == c
		}
		if !in {
			return c, true
		}
	}
	return "", false
}

func mutations() []mutation {
	return []mutation{
		{"observer location", always, func(e *Event, _ ActionSpec) { e.Observer.Location = "" }, "observer.location"},
		{"dst missing", func(s ActionSpec, e Event) bool { return s.Rules.DstRequired && e.Status != StatusDenied }, func(e *Event, _ ActionSpec) { e.DstEndpoint = nil }, "dst_endpoint"},
		{"dst empty", func(_ ActionSpec, e Event) bool { return e.DstEndpoint != nil }, func(e *Event, _ ActionSpec) { e.DstEndpoint.Hostname, e.DstEndpoint.IP = "", "" }, "dst_endpoint"},
		{"dst service", func(_ ActionSpec, e Event) bool { return e.DstEndpoint != nil }, func(e *Event, _ ActionSpec) { e.DstEndpoint.Service = "" }, "dst_endpoint.service"},
		{"dst ip", func(_ ActionSpec, e Event) bool { return e.DstEndpoint != nil }, func(e *Event, _ ActionSpec) { e.DstEndpoint.IP = "1.2.3" }, "dst_endpoint.ip"},
		{"duration missing", func(s ActionSpec, e Event) bool { return s.Rules.DurationRequired && e.Status != StatusDenied }, func(e *Event, _ ActionSpec) { e.DurationMS = nil }, "duration_ms"},
		{"duration negative", always, func(e *Event, _ ActionSpec) { v := int64(-1); e.DurationMS = &v }, "duration_ms"},
		{"bytes_out missing", func(s ActionSpec, e Event) bool { return s.Rules.BytesOutRequired && e.Status == StatusSuccess }, func(e *Event, _ ActionSpec) { e.BytesOut = nil }, "bytes_out"},
		{"bytes_out negative", always, func(e *Event, _ ActionSpec) { v := int64(-5); e.BytesOut = &v }, "bytes_out"},
		{"bytes_in negative", always, func(e *Event, _ ActionSpec) { v := int64(-5); e.BytesIn = &v }, "bytes_in"},
		{"failure missing", func(s ActionSpec, _ Event) bool { return s.Rules.FailureRequired }, func(e *Event, _ ActionSpec) { e.Failure = nil }, "failure"},
		{"failure started", always, func(e *Event, _ ActionSpec) { e.Failure = &FailureInfo{Cause: "x"} }, "failure.started_at"},
		{"failure cause", always, func(e *Event, _ ActionSpec) { e.Failure = &FailureInfo{StartedAt: testEpoch} }, "failure.cause"},
		{"failure restored before start", always, func(e *Event, _ ActionSpec) {
			r := testEpoch.Add(-time.Hour)
			e.Failure = &FailureInfo{StartedAt: testEpoch, RestoredAt: &r, Cause: "x"}
		}, "failure.restored_at"},
		{"failure restored missing", func(s ActionSpec, _ Event) bool { return s.Rules.RestoredRequired }, func(e *Event, _ ActionSpec) { e.Failure.RestoredAt = nil }, "failure.restored_at"},
		{"justification missing", func(s ActionSpec, _ Event) bool { return s.Rules.JustificationRequired }, func(e *Event, _ ActionSpec) { e.Authorization.Justification = " " }, "authorization.justification"},
		{"justification too long", always, func(e *Event, _ ActionSpec) { e.Authorization.Justification = strings.Repeat("a", maxJustifyBytes+1) }, "authorization.justification"},
		{"justification secret", always, func(e *Event, _ ActionSpec) { e.Authorization.Justification = "use " + fakePEMHeader() }, "authorization.justification"},
		{"incident missing", func(s ActionSpec, _ Event) bool { return s.Rules.IncidentRequired }, func(e *Event, _ ActionSpec) { e.Correlation.IncidentID = "" }, "correlation.incident_id"},
		{"hold id missing", func(s ActionSpec, _ Event) bool { return s.Rules.HoldRequired }, func(e *Event, _ ActionSpec) { e.Privacy.HoldID = "" }, "privacy.hold_id"},
		{"legal hold without id", always, func(e *Event, _ ActionSpec) { e.Privacy.LegalHold, e.Privacy.HoldID = true, "" }, "privacy.hold_id"},
		{"retention locked", func(s ActionSpec, _ Event) bool { return s.Rules.RetentionLocked }, func(e *Event, _ ActionSpec) { e.Privacy.RetentionClass = "short" }, "privacy.retention_class"},
		{"self service target", func(s ActionSpec, _ Event) bool { return s.Rules.SelfService }, func(e *Event, _ ActionSpec) { e.Targets[0].UID = "someone-else" }, "targets[0].uid"},
		{"classified any", func(s ActionSpec, _ Event) bool { return len(s.Rules.ClassifiedAny) > 0 }, func(e *Event, _ ActionSpec) { e.Targets[0].Classification = nil }, "targets[0].classification"},
		{"privacy_request missing", func(s ActionSpec, _ Event) bool { return s.Rules.PrivacyRequest != "" }, func(e *Event, _ ActionSpec) { e.PrivacyRequest = nil }, "privacy_request"},
		{"privacy_request forbidden", func(s ActionSpec, _ Event) bool { return s.Rules.PrivacyRequest == "" }, func(e *Event, _ ActionSpec) {
			e.PrivacyRequest = &PrivacyRequest{Type: PrivacyAccess, ReceivedAt: testEpoch, Channel: "x"}
		}, "privacy_request"},
		{"privacy_request type", func(s ActionSpec, _ Event) bool { return s.Rules.PrivacyRequest != "" }, func(e *Event, _ ActionSpec) { e.PrivacyRequest.Type = "export" }, "privacy_request.type"},
		{"privacy_request type mismatch", func(s ActionSpec, _ Event) bool {
			return s.Rules.PrivacyRequest == PrivacyAccess || s.Rules.PrivacyRequest == PrivacyDelete
		}, func(e *Event, s ActionSpec) {
			if s.Rules.PrivacyRequest == PrivacyAccess {
				e.PrivacyRequest.Type = PrivacyDelete
			} else {
				e.PrivacyRequest.Type = PrivacyAccess
			}
		}, "privacy_request.type"},
		{"privacy_request channel", func(s ActionSpec, _ Event) bool { return s.Rules.PrivacyRequest != "" }, func(e *Event, _ ActionSpec) { e.PrivacyRequest.Channel = "" }, "privacy_request.channel"},
		{"privacy_request received", func(s ActionSpec, _ Event) bool { return s.Rules.PrivacyRequest != "" }, func(e *Event, _ ActionSpec) { e.PrivacyRequest.ReceivedAt = time.Time{} }, "privacy_request.received_at"},
		{"privacy_request responded early", func(s ActionSpec, _ Event) bool { return s.Rules.PrivacyRequest != "" }, func(e *Event, _ ActionSpec) {
			r := e.PrivacyRequest.ReceivedAt.Add(-time.Hour)
			e.PrivacyRequest.RespondedAt = &r
		}, "privacy_request.responded_at"},
		{"result needs responded_at", func(s ActionSpec, _ Event) bool { return s.Action == ActionPrivacyRequestResult }, func(e *Event, _ ActionSpec) { e.PrivacyRequest.RespondedAt = nil }, "privacy_request.responded_at"},
		{"result needs response_type", func(s ActionSpec, _ Event) bool { return s.Action == ActionPrivacyRequestResult }, func(e *Event, _ ActionSpec) { e.PrivacyRequest.ResponseType = "" }, "privacy_request.response_type"},
		{"result bad response_type", func(s ActionSpec, _ Event) bool { return s.Rules.PrivacyRequest != "" }, func(e *Event, _ ActionSpec) { e.PrivacyRequest.ResponseType = "ignored" }, "privacy_request.response_type"},
		{"denial basis", func(s ActionSpec, _ Event) bool { return s.Rules.PrivacyRequest != "" }, func(e *Event, _ ActionSpec) {
			e.PrivacyRequest.ResponseType, e.PrivacyRequest.DenialBasis = ResponseDenied, ""
		}, "privacy_request.denial_basis"},
		{"schema", always, func(e *Event, _ ActionSpec) { e.Schema = "fd.audit.v0" }, "schema"},
		{"event_id", always, func(e *Event, _ ActionSpec) { e.EventID = "123" }, "event_id"},
		{"event_id not v7", always, func(e *Event, _ ActionSpec) { e.EventID = "6ba7b810-9dad-11d1-80b4-00c04fd430c8" }, "event_id"},
		{"time missing", always, func(e *Event, _ ActionSpec) { e.Time = time.Time{} }, "time"},
		{"time not UTC", always, func(e *Event, _ ActionSpec) { e.Time = e.Time.In(time.FixedZone("x", 3600)) }, "time"},
		{"observed_time missing", always, func(e *Event, _ ActionSpec) { e.ObservedTime = time.Time{} }, "observed_time"},
		{"time_sync", always, func(e *Event, _ ActionSpec) { e.TimeSync.Source = "gps" }, "time_sync.source"},
		{"class_uid", always, func(e *Event, _ ActionSpec) { e.ClassUID++ }, "class_uid"},
		{"class_name", always, func(e *Event, _ ActionSpec) { e.ClassName = "X" }, "class_name"},
		{"activity_id", always, func(e *Event, _ ActionSpec) { e.ActivityID += 7 }, "activity_id"},
		{"activity_name", always, func(e *Event, _ ActionSpec) { e.ActivityName = "X" }, "activity_name"},
		{"severity out of range", always, func(e *Event, _ ActionSpec) { e.SeverityID = 0 }, "severity_id"},
		{"severity name", always, func(e *Event, _ ActionSpec) { e.Severity = "Spicy" }, "severity"},
		{"severity lowered", func(s ActionSpec, _ Event) bool { return s.Severity > 1 }, func(e *Event, s ActionSpec) { e.SeverityID = s.Severity - 1; e.Severity = SeverityName(e.SeverityID) }, "severity_id"},
		{"status", always, func(e *Event, _ ActionSpec) { e.Status = "ok" }, "status"},
		{"failure needs code", always, func(e *Event, _ ActionSpec) { e.Status, e.StatusCode, e.StatusDetail = StatusFailure, "", "x" }, "status_code"},
		{"failure needs detail", always, func(e *Event, _ ActionSpec) { e.Status, e.StatusCode, e.StatusDetail = StatusFailure, "E", "" }, "status_detail"},
		{"denied needs detail", always, func(e *Event, _ ActionSpec) { e.Status, e.StatusCode, e.StatusDetail = StatusDenied, "E", "" }, "status_detail"},
		{"message missing", always, func(e *Event, _ ActionSpec) { e.Message = "  " }, "message"},
		{"message too long", always, func(e *Event, _ ActionSpec) { e.Message = strings.Repeat("a", maxMessageBytes+1) }, "message"},
		{"message newline", always, func(e *Event, _ ActionSpec) { e.Message = "line one\nline two" }, "message"},
		{"actor type", always, func(e *Event, _ ActionSpec) { e.Actor.Type = "robot" }, "actor.type"},
		{"actor identity", always, func(e *Event, _ ActionSpec) { e.Actor.UID, e.Actor.Name = "", "" }, "actor.uid"},
		{"actor type not permitted", func(s ActionSpec, _ Event) bool { return len(s.Rules.ActorTypes) > 0 }, func(e *Event, s ActionSpec) {
			for _, t := range []ActorType{ActorUser, ActorService, ActorWorkflow, ActorSystem} {
				if containsActorType(s.Rules.ActorTypes, t) {
					continue
				}
				e.Actor.Type = t
				e.Actor.WorkflowUID = "wf"
				e.Actor.Auth = &ActorAuth{Method: "x"}
				e.SrcEndpoint = &Endpoint{IP: "192.0.2.1"}
				return
			}
		}, "actor.type"},
		{"workflow uid", func(_ ActionSpec, e Event) bool { return e.Actor.Type == ActorWorkflow }, func(e *Event, _ ActionSpec) { e.Actor.WorkflowUID = "" }, "actor.workflow_uid"},
		{"user auth", func(s ActionSpec, e Event) bool { return e.Actor.Type == ActorUser && !s.Rules.Unauthenticated }, func(e *Event, _ ActionSpec) { e.Actor.Auth = nil }, "actor.auth.method"},
		{"assurance", func(_ ActionSpec, e Event) bool { return e.Actor.Auth != nil }, func(e *Event, _ ActionSpec) { e.Actor.Auth.Assurance = "aal9" }, "actor.auth.assurance"},
		{"on_behalf_of", always, func(e *Event, _ ActionSpec) { e.Actor.OnBehalfOf = &Principal{} }, "actor.on_behalf_of"},
		{"src missing", func(s ActionSpec, e Event) bool {
			return !s.Rules.SrcOptional && (e.Actor.Type == ActorUser || e.Actor.Type == ActorService)
		}, func(e *Event, _ ActionSpec) { e.SrcEndpoint = nil }, "src_endpoint"},
		{"src bad ip", func(_ ActionSpec, e Event) bool { return e.SrcEndpoint != nil }, func(e *Event, _ ActionSpec) { e.SrcEndpoint.IP = "999.1.1.1" }, "src_endpoint.ip"},
		{"src empty", func(_ ActionSpec, e Event) bool { return e.SrcEndpoint != nil }, func(e *Event, _ ActionSpec) { e.SrcEndpoint.IP, e.SrcEndpoint.Hostname = "", "" }, "src_endpoint"},
		{"src port", func(_ ActionSpec, e Event) bool { return e.SrcEndpoint != nil }, func(e *Event, _ ActionSpec) { e.SrcEndpoint.Port = 70000 }, "src_endpoint.port"},
		{"targets missing", func(s ActionSpec, _ Event) bool { return s.Rules.Targets == TargetsRequired }, func(e *Event, _ ActionSpec) { e.Targets = nil }, "targets"},
		{"target type invalid", func(_ ActionSpec, e Event) bool { return len(e.Targets) > 0 }, func(e *Event, _ ActionSpec) { e.Targets[0].Type = "toaster" }, "targets[0].type"},
		{"target type not permitted", func(s ActionSpec, e Event) bool {
			_, ok := nonSecretTargetTypeOutside(s)
			return ok && len(e.Targets) > 0
		}, func(e *Event, s ActionSpec) { e.Targets[0].Type, _ = nonSecretTargetTypeOutside(s) }, "targets[0].type"},
		{"target identifier", func(_ ActionSpec, e Event) bool { return len(e.Targets) > 0 }, func(e *Event, _ ActionSpec) {
			e.Targets[0].UID, e.Targets[0].Name, e.Targets[0].DN, e.Targets[0].SID = "", "", "", ""
		}, "targets[0]"},
		{"target directory", func(_ ActionSpec, e Event) bool { return len(e.Targets) > 0 }, func(e *Event, _ ActionSpec) { e.Targets[0].Directory = "ldap" }, "targets[0].directory"},
		{"target classification", func(_ ActionSpec, e Event) bool { return len(e.Targets) > 0 }, func(e *Event, _ ActionSpec) {
			e.Targets[0].Classification = append(e.Targets[0].Classification, "spicy")
		}, "targets[0].classification"},
		{"secret target unclassified", func(s ActionSpec, e Event) bool { return s.Rules.SecretAction && len(e.Targets) > 0 }, func(e *Event, _ ActionSpec) {
			e.Targets[0].Classification = nil
		}, "targets[0].classification"},
		{"too many targets", always, func(e *Event, _ ActionSpec) { e.Targets = make([]Target, maxTargets+1) }, "targets"},
		{"changes missing", func(s ActionSpec, e Event) bool {
			return s.Rules.Changes == ChangesRequired && e.Status == StatusSuccess
		}, func(e *Event, _ ActionSpec) { e.Changes = nil }, "changes"},
		{"changes forbidden", func(s ActionSpec, _ Event) bool { return s.Rules.Changes == ChangesForbidden }, func(e *Event, _ ActionSpec) {
			e.Changes = []Change{{Attribute: "a", Operation: OpAdd, After: "b"}}
		}, "changes"},
		{"change attribute", func(s ActionSpec, _ Event) bool { return s.Rules.Changes != ChangesForbidden }, func(e *Event, _ ActionSpec) {
			e.Changes = []Change{{Attribute: "", Operation: OpAdd, After: "b"}}
		}, "changes[0].attribute"},
		{"change operation", func(s ActionSpec, _ Event) bool { return s.Rules.Changes != ChangesForbidden }, func(e *Event, _ ActionSpec) {
			e.Changes = []Change{{Attribute: "a", Operation: "set", After: "b"}}
		}, "changes[0].operation"},
		{"change empty", func(s ActionSpec, _ Event) bool { return s.Rules.Changes != ChangesForbidden }, func(e *Event, _ ActionSpec) {
			e.Changes = []Change{{Attribute: "a", Operation: OpAdd}}
		}, "changes[0]"},
		{"secret attribute not redacted", func(s ActionSpec, _ Event) bool { return s.Rules.Changes != ChangesForbidden }, func(e *Event, _ ActionSpec) {
			e.Changes = []Change{{Attribute: "UnicodePwd", Operation: OpReplace, After: "x"}}
		}, "changes[0]"},
		{"redacted with values", func(s ActionSpec, _ Event) bool { return s.Rules.Changes != ChangesForbidden }, func(e *Event, _ ActionSpec) {
			e.Changes = []Change{{Attribute: "a", Operation: OpReplace, Redacted: true, After: "x"}}
		}, "changes[0]"},
		{"fingerprint without redaction", func(s ActionSpec, _ Event) bool { return s.Rules.Changes != ChangesForbidden }, func(e *Event, _ ActionSpec) {
			e.Changes = []Change{{Attribute: "a", Operation: OpReplace, After: "x", Fingerprint: "hmac-sha256:k:" + strings.Repeat("a", 64)}}
		}, "changes[0].fingerprint"},
		{"fingerprint malformed", func(s ActionSpec, _ Event) bool { return s.Rules.Changes != ChangesForbidden }, func(e *Event, _ ActionSpec) {
			e.Changes = []Change{{Attribute: "a", Operation: OpReplace, Redacted: true, Fingerprint: "abc"}}
		}, "changes[0].fingerprint"},
		{"truncated without hash", func(s ActionSpec, _ Event) bool { return s.Rules.Changes != ChangesForbidden }, func(e *Event, _ ActionSpec) {
			e.Changes = []Change{{Attribute: "a", Operation: OpReplace, After: "x", Truncated: true}}
		}, "changes[0].truncated"},
		{"hash without truncation", func(s ActionSpec, _ Event) bool { return s.Rules.Changes != ChangesForbidden }, func(e *Event, _ ActionSpec) {
			e.Changes = []Change{{Attribute: "a", Operation: OpReplace, After: "x", AfterSHA256: strings.Repeat("a", 64)}}
		}, "changes[0].truncated"},
		{"bad truncation hash", func(s ActionSpec, _ Event) bool { return s.Rules.Changes != ChangesForbidden }, func(e *Event, _ ActionSpec) {
			e.Changes = []Change{{Attribute: "a", Operation: OpReplace, After: "x", Truncated: true, AfterSHA256: "zz"}}
		}, "changes[0].after_sha256"},
		{"redacted truncated", func(s ActionSpec, _ Event) bool { return s.Rules.Changes != ChangesForbidden }, func(e *Event, _ ActionSpec) {
			e.Changes = []Change{{Attribute: "a", Operation: OpReplace, Redacted: true, Truncated: true}}
		}, "changes[0].truncated"},
		{"change value too long", func(s ActionSpec, _ Event) bool { return s.Rules.Changes != ChangesForbidden }, func(e *Event, _ ActionSpec) {
			e.Changes = []Change{{Attribute: "a", Operation: OpReplace, After: strings.Repeat("a", DefaultMaxValueBytes+10)}}
		}, "changes[0].after"},
		{"too many changes", func(s ActionSpec, _ Event) bool { return s.Rules.Changes != ChangesForbidden }, func(e *Event, _ ActionSpec) {
			e.Changes = make([]Change, maxChanges+1)
		}, "changes"},
		{"secret action change with values", func(s ActionSpec, _ Event) bool { return s.Rules.SecretAction && s.Rules.Changes != ChangesForbidden }, func(e *Event, _ ActionSpec) {
			e.Changes = []Change{{Attribute: "notes", Operation: OpReplace, After: "plain"}}
		}, "changes[0]"},
		{"decision", always, func(e *Event, _ ActionSpec) { e.Authorization.Decision = "" }, "authorization.decision"},
		{"reasons missing", always, func(e *Event, _ ActionSpec) {
			e.Authorization.Reasons, e.Authorization.PolicyIDs, e.Authorization.IntentID = nil, nil, ""
		}, "authorization.reasons"},
		{"denied but allow", func(_ ActionSpec, e Event) bool { return e.Authorization.Decision == DecisionAllow }, func(e *Event, _ ActionSpec) {
			e.Status, e.StatusCode, e.StatusDetail = StatusDenied, "E", "no"
		}, "authorization.decision"},
		{"deny but success", func(_ ActionSpec, e Event) bool { return e.Status == StatusSuccess }, func(e *Event, _ ActionSpec) { e.Authorization.Decision = DecisionDeny }, "status"},
		{"intent version alone", always, func(e *Event, _ ActionSpec) { e.Authorization.IntentID, e.Authorization.IntentVersion = "", "3" }, "authorization.intent_version"},
		{"self approval", func(_ ActionSpec, e Event) bool { return e.Authorization.Decision == DecisionAllow }, func(e *Event, _ ActionSpec) { e.Authorization.SelfApproval = true }, "authorization.self_approval"},
		{"approval fields", always, func(e *Event, _ ActionSpec) {
			e.Authorization.Approvals = []Approval{{ActorUID: "", Decision: "maybe"}}
		}, "authorization.approvals[0]"},
		{"approver is subject", func(_ ActionSpec, e Event) bool { return e.Authorization.Decision == DecisionAllow }, func(e *Event, _ ActionSpec) {
			e.Privacy.DataSubjects = []string{"u-x"}
			e.Authorization.Approvals = []Approval{{ActorUID: "u-x", At: testEpoch, Decision: ApprovalApprove}}
		}, "authorization.approvals[0].actor_uid"},
		{"approvals missing", func(s ActionSpec, e Event) bool {
			return s.Rules.ApprovalsOnAllow && e.Authorization.Decision == DecisionAllow
		}, func(e *Event, _ ActionSpec) { e.Authorization.Approvals = nil }, "authorization.approvals"},
		{"only rejections", func(s ActionSpec, e Event) bool {
			return s.Rules.ApprovalsOnAllow && e.Authorization.Decision == DecisionAllow
		}, func(e *Event, _ ActionSpec) {
			e.Authorization.Approvals = []Approval{{ActorUID: "a", At: testEpoch, Decision: ApprovalReject}}
		}, "authorization.approvals"},
		{"sod unchecked", func(s ActionSpec, e Event) bool {
			return s.Rules.ApprovalsOnAllow && e.Authorization.Decision == DecisionAllow
		}, func(e *Event, _ ActionSpec) { e.Authorization.SoDChecked = false }, "authorization.sod_checked"},
		{"verification missing", func(s ActionSpec, _ Event) bool { return s.Rules.HelpDeskVerification }, func(e *Event, _ ActionSpec) { e.Authorization.Verification = nil }, "authorization.verification"},
		{"verification failed on success", func(s ActionSpec, e Event) bool { return s.Rules.HelpDeskVerification && e.Status == StatusSuccess }, func(e *Event, _ ActionSpec) {
			e.Authorization.Verification.Result = VerificationFail
		}, "authorization.verification.result"},
		{"verification result", func(s ActionSpec, _ Event) bool { return s.Rules.HelpDeskVerification }, func(e *Event, _ ActionSpec) {
			e.Authorization.Verification.Result = "maybe"
		}, "authorization.verification.result"},
		{"verification fields", func(s ActionSpec, _ Event) bool { return s.Rules.HelpDeskVerification }, func(e *Event, _ ActionSpec) {
			e.Authorization.Verification = &Verification{Result: VerificationPass}
		}, "authorization.verification.method"},
		{"help desk role needs verification", func(s ActionSpec, _ Event) bool { return s.Rules.HelpDeskVerification }, func(e *Event, _ ActionSpec) {
			e.Actor.OnBehalfOf, e.Actor.Roles, e.Authorization.Verification = nil, []string{"help_desk"}, nil
		}, "authorization.verification"},
		{"break glass flag", func(s ActionSpec, _ Event) bool { return s.Rules.BreakGlass }, func(e *Event, _ ActionSpec) { e.Authorization.BreakGlass = false }, "authorization.break_glass"},
		{"break glass severity", always, func(e *Event, _ ActionSpec) {
			e.Authorization.BreakGlass, e.SeverityID, e.Severity = true, 3, "Medium"
		}, "severity_id"},
		{"correlation uid", always, func(e *Event, _ ActionSpec) { e.Correlation.CorrelationUID = "abc" }, "correlation.correlation_uid"},
		{"traceparent", always, func(e *Event, _ ActionSpec) { e.Correlation.Traceparent = "00-zz" }, "correlation.traceparent"},
		{"traceparent zero", always, func(e *Event, _ ActionSpec) {
			e.Correlation.Traceparent = "00-" + strings.Repeat("0", 32) + "-" + strings.Repeat("1", 16) + "-01"
		}, "correlation.traceparent"},
		{"parent event", always, func(e *Event, _ ActionSpec) { e.Correlation.ParentEventID = e.EventID }, "correlation.parent_event_id"},
		{"flight id", func(s ActionSpec, _ Event) bool { return s.Rules.FlightRequired }, func(e *Event, _ ActionSpec) { e.Correlation.FlightID = "" }, "correlation.flight_id"},
		{"flight stage", func(s ActionSpec, _ Event) bool { return s.Rules.FlightStageRequired }, func(e *Event, _ ActionSpec) { e.Correlation.FlightStage = "" }, "correlation.flight_stage"},
		{"stage without flight", always, func(e *Event, _ ActionSpec) { e.Correlation.FlightID, e.Correlation.FlightStage = "", "x" }, "correlation.flight_stage"},
		{"observer product", always, func(e *Event, _ ActionSpec) { e.Observer.Product = "" }, "observer.product"},
		{"observer version", always, func(e *Event, _ ActionSpec) { e.Observer.Version = "" }, "observer.version"},
		{"observer node", always, func(e *Event, _ ActionSpec) { e.Observer.NodeID = "" }, "observer.node_id"},
		{"observer deployment", always, func(e *Event, _ ActionSpec) { e.Observer.DeploymentID = "" }, "observer.deployment_id"},
		{"integrity partial", always, func(e *Event, _ ActionSpec) { e.Integrity.Seq = 5 }, "integrity"},
		{"purpose", always, func(e *Event, _ ActionSpec) { e.Privacy.Purpose = "marketing" }, "privacy.purpose"},
		{"retention", always, func(e *Event, _ ActionSpec) { e.Privacy.RetentionClass = "Forever!" }, "privacy.retention_class"},
		{"personal data path root", always, func(e *Event, _ ActionSpec) { e.Privacy.PersonalData = []string{"integrity.seq"} }, "privacy.personal_data[0]"},
		{"personal data overlap", always, func(e *Event, _ ActionSpec) { e.Privacy.PersonalData = []string{"actor.name", "actor.name"} }, "privacy.personal_data[1]"},
		{"personal data empty segment", always, func(e *Event, _ ActionSpec) { e.Privacy.PersonalData = []string{"actor..name"} }, "privacy.personal_data[0]"},
		{"data subject empty", always, func(e *Event, _ ActionSpec) { e.Privacy.DataSubjects = []string{""} }, "privacy.data_subjects[0]"},
		{"data subjects required", func(s ActionSpec, _ Event) bool { return s.Rules.DataSubjectsRequired }, func(e *Event, _ ActionSpec) { e.Privacy.DataSubjects = nil }, "privacy.data_subjects"},
		{"compliance empty", always, func(e *Event, _ ActionSpec) { e.Compliance = nil }, "compliance"},
		{"compliance malformed", always, func(e *Event, _ ActionSpec) { e.Compliance = append(e.Compliance, "not an id") }, "compliance["},
		{"compliance duplicate", always, func(e *Event, _ ActionSpec) { e.Compliance = append(e.Compliance, e.Compliance[0]) }, "compliance["},
		{"compliance missing mapping", always, func(e *Event, _ ActionSpec) { e.Compliance = e.Compliance[1:] }, "compliance"},
		{"secret in message", always, func(e *Event, _ ActionSpec) { e.Message = "token leak " + fakeJWT() }, "message"},
		{"secret in status detail", always, func(e *Event, _ ActionSpec) {
			e.Status, e.StatusCode, e.StatusDetail = StatusFailure, "E", "key "+fakeAWSKey()
			e.Authorization.Decision = DecisionDeny
		}, "status_detail"},
		{"control char in name", always, func(e *Event, _ ActionSpec) { e.Actor.Name = "evil\x1b[31m" }, "actor.name"},
		{"string too long", always, func(e *Event, _ ActionSpec) { e.Actor.Name = strings.Repeat("a", maxStringBytes+1) }, "actor.name"},
		{"unsafe number", always, func(e *Event, _ ActionSpec) {
			e.Changes = []Change{{Attribute: "n", Operation: OpAdd, After: float64(1 << 60)}}
		}, "$"},
	}
}

func hasPathPrefix(err error, prefix string) bool {
	for _, p := range Problems(err) {
		if strings.HasPrefix(p.Path, prefix) {
			return true
		}
	}
	return false
}

// TestValidateEveryAction runs the full mutation matrix over every action in
// the catalog: the sample validates, and each applicable mutation is rejected
// with a problem at the expected path.
func TestValidateEveryAction(t *testing.T) {
	t.Parallel()
	muts := mutations()
	for _, a := range DefaultCatalog().Actions() {
		t.Run(string(a), func(t *testing.T) {
			t.Parallel()
			spec, _ := DefaultCatalog().Lookup(a)
			base := buildSample(t, testDefaults(), NewManualClock(testEpoch), a)
			if err := Validate(base); err != nil {
				t.Fatalf("base: %v", err)
			}
			baseJSON, err := json.Marshal(base)
			if err != nil {
				t.Fatal(err)
			}
			applied := 0
			for _, m := range muts {
				if !m.applies(spec, base) {
					continue
				}
				applied++
				e, err := ParseEvent(baseJSON) // a cheap deep copy of the base event
				if err != nil {
					t.Fatal(err)
				}
				m.mutate(&e, spec)
				err = Validate(e)
				if err == nil {
					t.Errorf("%s: mutation accepted", m.name)
					continue
				}
				if !errors.Is(err, ErrInvalidEvent) {
					t.Errorf("%s: error is not ErrInvalidEvent", m.name)
				}
				if !hasPathPrefix(err, m.path) {
					t.Errorf("%s: no problem at %q; got %v", m.name, m.path, err)
				}
			}
			if applied < 65 {
				t.Errorf("only %d mutations applied", applied)
			}
		})
	}
}

func TestValidateUnknownAction(t *testing.T) {
	t.Parallel()
	e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionUserCreate)
	e.Action = "made.up"
	err := Validate(e)
	if !hasPathPrefix(err, "action") {
		t.Fatalf("got %v", err)
	}
}

func TestValidateStatusRestriction(t *testing.T) {
	t.Parallel()
	e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionAuthFailure)
	e.Status = StatusSuccess
	e.Authorization.Decision = DecisionAllow
	if err := Validate(e); !hasPathPrefix(err, "status") {
		t.Fatalf("auth.failure recorded as success was accepted: %v", err)
	}
}

func TestValidateFailureOfModification(t *testing.T) {
	t.Parallel()
	// A denied modification need not carry changes, but must carry a reason.
	b := sampleBuilder(testDefaults(), mustSpec(t, ActionUserDisable))
	b.changes = nil
	b.Outcome(StatusDenied, "E_POLICY", "policy denied the change")
	b.Authz(Authorization{Decision: DecisionDeny, PolicyIDs: []string{"p1"}})
	e, err := b.Build(NewManualClock(testEpoch))
	if err != nil {
		t.Fatal(err)
	}
	if e.SeverityID < SeverityMedium {
		t.Errorf("denied event severity %d below medium", e.SeverityID)
	}
}

func TestValidateSealed(t *testing.T) {
	t.Parallel()
	e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionUserCreate)
	if err := ValidateSealed(e); !hasPathPrefix(err, "integrity") {
		t.Fatalf("unsealed event passed ValidateSealed: %v", err)
	}
	l, _, _ := newTestLedger(t, 0)
	sealed, err := l.Append(t.Context(), e)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateSealed(sealed); err != nil {
		t.Fatal(err)
	}
	if err := Validate(sealed); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Event){
		"seq":        func(e *Event) { e.Integrity.Seq = 0; e.Integrity.Hash = "" },
		"prev_hash":  func(e *Event) { e.Integrity.PrevHash = "xyz" },
		"hash":       func(e *Event) { e.Integrity.Hash = "XYZ" },
		"key_id":     func(e *Event) { e.Integrity.KeyID = "" },
		"checkpoint": func(e *Event) { e.Integrity.CheckpointID = "nope" },
	} {
		c := sealed
		mut(&c)
		if err := ValidateSealed(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestProblemsHelper(t *testing.T) {
	t.Parallel()
	if Problems(nil) != nil {
		t.Error("nil should give nil")
	}
	wrapped := errors.Join(FieldError{Path: "a", Msg: "x"}, errors.New("plain"), errors.Join(FieldError{Path: "b", Msg: "y", Secret: true}))
	ps := Problems(wrapped)
	if len(ps) != 2 || ps[0].Path != "a" || ps[1].Path != "b" {
		t.Fatalf("got %+v", ps)
	}
	if !errors.Is(wrapped, ErrInvalidEvent) || !errors.Is(wrapped, ErrSecretDetected) {
		t.Error("sentinels not matched")
	}
	if errors.Is(FieldError{Path: "a"}, ErrSecretDetected) {
		t.Error("non-secret problem matched ErrSecretDetected")
	}
	if errors.Is(FieldError{Path: "a"}, ErrClosed) {
		t.Error("matched unrelated sentinel")
	}
	// Problems must also walk a single-wrapped chain.
	one := Problems(errors.Join(errors.New("wrap")))
	if len(one) != 0 {
		t.Errorf("got %v", one)
	}
	if got := (FieldError{Path: "p", Msg: "m"}).Error(); got != "p: m" {
		t.Errorf("got %q", got)
	}
}

func mustSpec(tb testing.TB, a Action) ActionSpec {
	tb.Helper()
	s, ok := DefaultCatalog().Lookup(a)
	if !ok {
		tb.Fatalf("no spec %s", a)
	}
	return s
}
