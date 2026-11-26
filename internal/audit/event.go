// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
)

// SchemaV1 is the value of Event.Schema for this envelope version.
const SchemaV1 = "fd.audit.v1"

// Status is the outcome of an audited action.
type Status string

// Status values.
const (
	StatusSuccess Status = "success"
	StatusFailure Status = "failure"
	StatusDenied  Status = "denied"
	StatusPending Status = "pending"
)

// Valid reports whether s is a defined status.
func (s Status) Valid() bool {
	switch s {
	case StatusSuccess, StatusFailure, StatusDenied, StatusPending:
		return true
	}
	return false
}

// ActorType says what kind of principal acted.
type ActorType string

// Actor types.
const (
	ActorUser     ActorType = "user"
	ActorService  ActorType = "service"
	ActorWorkflow ActorType = "workflow"
	ActorSystem   ActorType = "system"
)

// Valid reports whether t is a defined actor type.
func (t ActorType) Valid() bool {
	switch t {
	case ActorUser, ActorService, ActorWorkflow, ActorSystem:
		return true
	}
	return false
}

// TargetType says what kind of object an action touched.
type TargetType string

// Target types (spec section 3.2).
const (
	TargetUser           TargetType = "user"
	TargetGroup          TargetType = "group"
	TargetComputer       TargetType = "computer"
	TargetServiceAccount TargetType = "service_account"
	TargetGMSA           TargetType = "gmsa"
	TargetOU             TargetType = "ou"
	TargetGPO            TargetType = "gpo"
	TargetCertTemplate   TargetType = "cert_template"
	TargetIntent         TargetType = "intent"
	TargetFlight         TargetType = "flight"
	TargetSetting        TargetType = "setting"
	TargetAuditLog       TargetType = "audit_log"
	TargetSecret         TargetType = "secret"
)

var allTargetTypes = []TargetType{
	TargetUser, TargetGroup, TargetComputer, TargetServiceAccount, TargetGMSA, TargetOU,
	TargetGPO, TargetCertTemplate, TargetIntent, TargetFlight, TargetSetting, TargetAuditLog, TargetSecret,
}

// Valid reports whether t is a defined target type.
func (t TargetType) Valid() bool {
	return slices.Contains(allTargetTypes, t)
}

// Classification labels data sensitivity on a target (spec section 3.2).
type Classification string

// Classifications.
const (
	ClassPrivileged   Classification = "privileged"
	ClassPersonalData Classification = "personal_data"
	ClassSecret       Classification = "secret"
	ClassAudit        Classification = "audit"
	ClassRegulated    Classification = "regulated"
)

// Valid reports whether c is a defined classification.
func (c Classification) Valid() bool {
	switch c {
	case ClassPrivileged, ClassPersonalData, ClassSecret, ClassAudit, ClassRegulated:
		return true
	}
	return false
}

// Operation is a change operation on one attribute.
type Operation string

// Operations.
const (
	OpAdd     Operation = "add"
	OpRemove  Operation = "remove"
	OpReplace Operation = "replace"
)

// Valid reports whether o is a defined operation.
func (o Operation) Valid() bool { return o == OpAdd || o == OpRemove || o == OpReplace }

// Decision is an authorization decision.
type Decision string

// Decisions.
const (
	DecisionAllow Decision = "allow"
	DecisionDeny  Decision = "deny"
)

// Approval decisions. The spec leaves the vocabulary open; this package fixes it.
const (
	ApprovalApprove = "approve"
	ApprovalReject  = "reject"
)

// Verification results for help desk caller verification.
const (
	VerificationPass = "pass"
	VerificationFail = "fail"
)

// Privacy purposes (spec section 3.5).
const (
	PurposeSecurity         = "security"
	PurposeAccessManagement = "access_management"
	PurposeLegalObligation  = "legal_obligation"
)

// Event is the fd.audit.v1 envelope (spec section 2). Optional fields use
// omitempty exactly where the spec marks them optional.
type Event struct {
	Schema         string          `json:"schema"`
	EventID        string          `json:"event_id"`
	Time           time.Time       `json:"time"`
	ObservedTime   time.Time       `json:"observed_time"`
	TimeSync       TimeSync        `json:"time_sync"`
	ClassUID       int             `json:"class_uid"`
	ClassName      string          `json:"class_name"`
	ActivityID     int             `json:"activity_id"`
	ActivityName   string          `json:"activity_name"`
	Action         Action          `json:"action"`
	SeverityID     int             `json:"severity_id"`
	Severity       string          `json:"severity"`
	Status         Status          `json:"status"`
	StatusCode     string          `json:"status_code,omitempty"`
	StatusDetail   string          `json:"status_detail,omitempty"`
	Message        string          `json:"message"`
	Actor          Actor           `json:"actor"`
	SrcEndpoint    *Endpoint       `json:"src_endpoint,omitempty"`
	DstEndpoint    *RemoteEndpoint `json:"dst_endpoint,omitempty"`
	DurationMS     *int64          `json:"duration_ms,omitempty"`
	BytesIn        *int64          `json:"bytes_in,omitempty"`
	BytesOut       *int64          `json:"bytes_out,omitempty"`
	Failure        *FailureInfo    `json:"failure,omitempty"`
	Targets        []Target        `json:"targets"`
	Changes        []Change        `json:"changes,omitempty"`
	Authorization  Authorization   `json:"authorization"`
	Correlation    Correlation     `json:"correlation"`
	Observer       Observer        `json:"observer"`
	Integrity      Integrity       `json:"integrity"`
	Privacy        Privacy         `json:"privacy"`
	PrivacyRequest *PrivacyRequest `json:"privacy_request,omitempty"`
	Compliance     []string        `json:"compliance"`
}

// TimeSync records clock health (spec section 2). An unsynced clock is
// recorded as such, never hidden.
type TimeSync struct {
	Source   string `json:"source"` // ntp, ptp or host
	Synced   bool   `json:"synced"`
	OffsetMS int64  `json:"offset_ms"`
}

// AnonymousActorUID is the reserved actor UID for a caller that presented no
// credentials. No real account may use it (the colon is not valid in a
// directory UID).
const AnonymousActorUID = "fd:anonymous"

// AnonymousActor returns the actor for events that happen before a caller is
// authenticated: auth.failure when no credentials were presented, and
// request.rejected. It is a user actor without an auth block, which the
// catalog permits only for those actions.
func AnonymousActor() Actor {
	return Actor{Type: ActorUser, UID: AnonymousActorUID}
}

// Actor is who acted (spec section 3.1).
type Actor struct {
	Type            ActorType  `json:"type"`
	UID             string     `json:"uid,omitempty"`
	Name            string     `json:"name,omitempty"`
	UPN             string     `json:"upn,omitempty"`
	Domain          string     `json:"domain,omitempty"`
	SID             string     `json:"sid,omitempty"`
	Tier            string     `json:"tier,omitempty"`
	Roles           []string   `json:"roles,omitempty"`
	SessionUID      string     `json:"session_uid,omitempty"`
	Auth            *ActorAuth `json:"auth,omitempty"`
	OnBehalfOf      *Principal `json:"on_behalf_of,omitempty"`
	DelegatedBy     *Principal `json:"delegated_by,omitempty"`
	WorkflowUID     string     `json:"workflow_uid,omitempty"`
	WorkflowVersion string     `json:"workflow_version,omitempty"`
}

// Principal identifies a person or account an actor acted for. The spec does
// not define its shape; this is the minimum needed to answer "for whom".
type Principal struct {
	UID  string `json:"uid,omitempty"`
	Name string `json:"name,omitempty"`
	UPN  string `json:"upn,omitempty"`
}

// ActorAuth records how the actor authenticated.
type ActorAuth struct {
	Method    string     `json:"method,omitempty"`
	AMR       []string   `json:"amr,omitempty"`
	Assurance string     `json:"assurance,omitempty"` // aal1, aal2 or aal3
	MFA       bool       `json:"mfa"`
	StepUpAt  *time.Time `json:"step_up_at,omitempty"`
}

// Endpoint is where a request came from (spec section 2, src_endpoint).
type Endpoint struct {
	IP              string `json:"ip,omitempty"`
	Port            int    `json:"port,omitempty"`
	Hostname        string `json:"hostname,omitempty"`
	UserAgent       string `json:"user_agent,omitempty"`
	DeviceID        string `json:"device_id,omitempty"`
	DeviceCompliant *bool  `json:"device_compliant,omitempty"`
}

// RemoteEndpoint is the remote system an action reached (spec section 2,
// dst_endpoint): a directory host, connector service or tenant.
type RemoteEndpoint struct {
	Hostname string `json:"hostname,omitempty"`
	IP       string `json:"ip,omitempty"`
	Service  string `json:"service"` // for example ldaps, graph, okta
	Tenant   string `json:"tenant,omitempty"`
}

// FailureInfo describes a failure of the logging system or a connector
// (spec section 2, failure): when it started, when it was restored, and why.
type FailureInfo struct {
	StartedAt  time.Time  `json:"started_at"`
	RestoredAt *time.Time `json:"restored_at,omitempty"`
	Cause      string     `json:"cause"`
}

// Privacy request types, channels aside (spec section 3.6).
const (
	PrivacyAccess  = "access"
	PrivacyDelete  = "delete"
	PrivacyCorrect = "correct"
	PrivacyOptOut  = "opt_out"
	PrivacyLimit   = "limit"
)

// Privacy request response types (spec section 3.6).
const (
	ResponseComplied  = "complied"
	ResponsePartially = "partially"
	ResponseDenied    = "denied"
)

// PrivacyRequest is the consumer-request record carried by privacy.request.*
// events (spec section 3.6). Such events are kept at least 24 months.
type PrivacyRequest struct {
	Type         string     `json:"type"`
	ReceivedAt   time.Time  `json:"received_at"`
	Channel      string     `json:"channel"`
	RespondedAt  *time.Time `json:"responded_at,omitempty"`
	ResponseType string     `json:"response_type,omitempty"`
	DenialBasis  string     `json:"denial_basis,omitempty"`
}

// Target is an object an action touched (spec section 3.2).
type Target struct {
	Type           TargetType       `json:"type"`
	UID            string           `json:"uid,omitempty"`
	SID            string           `json:"sid,omitempty"`
	DN             string           `json:"dn,omitempty"`
	Name           string           `json:"name,omitempty"`
	Domain         string           `json:"domain,omitempty"`
	Directory      string           `json:"directory,omitempty"` // ad, okta, entra or internal
	Tier           string           `json:"tier,omitempty"`
	Classification []Classification `json:"classification,omitempty"`
}

// HasClassification reports whether the target carries c.
func (t Target) HasClassification(c Classification) bool {
	return slices.Contains(t.Classification, c)
}

// Change is one attribute change (spec section 3.3).
//
// Secrets are never present: a Redacted change carries no Before or After and
// may carry a keyed Fingerprint. Over-long values are truncated, flagged, and
// accompanied by the SHA-256 of the full value.
type Change struct {
	Attribute    string    `json:"attribute"`
	Operation    Operation `json:"operation"`
	Before       any       `json:"before,omitempty"`
	After        any       `json:"after,omitempty"`
	Redacted     bool      `json:"redacted,omitempty"`
	Fingerprint  string    `json:"fingerprint,omitempty"`
	Truncated    bool      `json:"truncated,omitempty"`
	BeforeSHA256 string    `json:"before_sha256,omitempty"`
	AfterSHA256  string    `json:"after_sha256,omitempty"`
}

// Authorization records why an action was allowed or denied (spec section 3.4).
type Authorization struct {
	Decision      Decision      `json:"decision"`
	IntentID      string        `json:"intent_id,omitempty"`
	IntentVersion string        `json:"intent_version,omitempty"`
	PolicyIDs     []string      `json:"policy_ids,omitempty"`
	Reasons       []string      `json:"reasons,omitempty"`
	Approvals     []Approval    `json:"approvals,omitempty"`
	SoDChecked    bool          `json:"sod_checked"`
	SelfApproval  bool          `json:"self_approval"`
	Ticket        string        `json:"ticket,omitempty"`
	Justification string        `json:"justification,omitempty"`
	Verification  *Verification `json:"verification,omitempty"`
	BreakGlass    bool          `json:"break_glass"`
}

// Approval is one approver's decision.
type Approval struct {
	ActorUID string    `json:"actor_uid"`
	Name     string    `json:"name,omitempty"`
	At       time.Time `json:"at"`
	Decision string    `json:"decision"`
}

// Verification records help desk caller verification.
type Verification struct {
	Method string    `json:"method"`
	Result string    `json:"result"`
	At     time.Time `json:"at"`
}

// Correlation links related events (spec section 2).
type Correlation struct {
	CorrelationUID string `json:"correlation_uid"`
	Traceparent    string `json:"traceparent,omitempty"`
	ParentEventID  string `json:"parent_event_id,omitempty"`
	RequestID      string `json:"request_id,omitempty"`
	ChangeSetID    string `json:"change_set_id,omitempty"`
	FlightID       string `json:"flight_id,omitempty"`
	FlightStage    string `json:"flight_stage,omitempty"`
	IncidentID     string `json:"incident_id,omitempty"`
}

// Observer identifies the Faithful Directory node that recorded the event.
type Observer struct {
	Product      string `json:"product"`
	Version      string `json:"version"`
	NodeID       string `json:"node_id"`
	DeploymentID string `json:"deployment_id"`
	Location     string `json:"location"`            // site or region label
	TenantID     string `json:"tenant_id,omitempty"` // reserved
}

// Integrity is the ledger chain data. The ledger assigns every field; events
// built by the Builder have the zero value.
//
// Hash is excluded from the hashed form. CheckpointID, when set, is the most
// recent checkpoint that existed when the event was chained.
type Integrity struct {
	Seq          uint64 `json:"seq"`
	PrevHash     string `json:"prev_hash"`
	Hash         string `json:"hash"`
	CheckpointID string `json:"checkpoint_id,omitempty"`
	KeyID        string `json:"key_id"`
}

// Privacy drives pseudonymization and data-subject requests (spec section 3.5).
type Privacy struct {
	PersonalData   []string `json:"personal_data"`
	DataSubjects   []string `json:"data_subjects"`
	Purpose        string   `json:"purpose"`
	RetentionClass string   `json:"retention_class"`
	Pseudonymized  bool     `json:"pseudonymized"`
	LegalHold      bool     `json:"legal_hold"`
	HoldID         string   `json:"hold_id,omitempty"`
	// Redactions lists the values Build replaced with "[REDACTED:<kind>]"
	// because they matched a secret pattern. See Redaction. Omitted when empty.
	Redactions []Redaction `json:"redactions,omitempty"`
	// Escapes lists the other changes Build made to text, in the same shape:
	// characters it replaced with visible \u{XXXX} escapes (kinds control,
	// bidi, invisible and line-separator), a literal "[REDACTED:" it wrote as
	// "[REDACTED\:" (marker) and text it cut to fit (truncated). Omitted when
	// empty. See Escape.
	Escapes []Escape `json:"escapes,omitempty"`
}

// Escape records one place where Build changed text without removing a
// secret. It has the shape of Redaction: Path as there, and Kind one of
// EscapeKinds. It never holds the text that was changed.
type Escape = Redaction

// Redaction records one secret that Build replaced in place. It never holds
// the secret, or any part of it.
type Redaction struct {
	// Path is where the replacement was made: schema fields joined by dots and
	// list positions in brackets, for example "message", "targets[0].name" or
	// "changes[2].after". For a value inside a change's before or after the
	// path stops at that value; member names below it are never recorded.
	Path string `json:"path"`
	// Kind is the pattern that matched, one of RedactionKinds, for example
	// "jwt", "secret-assignment" or "password-phrase". The replacement text is
	// "[REDACTED:" followed by the kind and "]".
	Kind string `json:"kind"`
}

// MarshalJSON renders the event. Nil slices that the spec requires are emitted
// as empty arrays so every serialization has the same shape.
func (e Event) MarshalJSON() ([]byte, error) {
	type plain Event
	p := plain(e)
	if p.Targets == nil {
		p.Targets = []Target{}
	}
	if p.Compliance == nil {
		p.Compliance = []string{}
	}
	if p.Privacy.PersonalData == nil {
		p.Privacy.PersonalData = []string{}
	}
	if p.Privacy.DataSubjects == nil {
		p.Privacy.DataSubjects = []string{}
	}
	// Not json.Marshal: it would HTML-escape "<" to six bytes inside the text
	// that marshalRecord means to write unescaped.
	return marshalRecord(p)
}

// decodeStrict parses one JSON value into v, rejecting unknown fields,
// duplicate keys and trailing data. Numbers keep their literal text.
//
// It also requires the record to be exactly what this package would write for
// the parsed value: after decoding, v is serialized again and the two
// canonical forms must be equal. That closes every way for content to sit in
// the stored line without being in the hashed form: fields matched by a
// different spelling of the key (encoding/json matches keys case-insensitively),
// omitted fields that decode to zero values, and explicit empty values of
// fields that are normally omitted. What is stored, what is parsed and what is
// hashed are then the same thing.
func decodeStrict(data []byte, v any) error {
	canon, err := Canonicalize(data)
	if err != nil {
		// Canonicalize rejects duplicate keys, bad syntax and unsafe numbers.
		return fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data", ErrCorrupt)
	}
	again, err := CanonicalJSON(v)
	if err != nil || !bytes.Equal(canon, again) {
		return fmt.Errorf("%w: record is not in the form this package writes (misspelled, missing or redundant fields)", ErrCorrupt)
	}
	return nil
}

// ParseEvent decodes one event from JSON strictly: unknown fields, duplicate
// keys and trailing data are errors, so nothing can hide outside the hashed form.
func ParseEvent(data []byte) (Event, error) {
	var e Event
	if err := decodeStrict(data, &e); err != nil {
		return Event{}, err
	}
	return e, nil
}

// The two sides of a change.
const (
	sideBefore = "before"
	sideAfter  = "after"
)
