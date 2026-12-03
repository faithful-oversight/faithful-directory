// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

// Actions (spec section 4, revision 2). The catalog in defaultSpecs must
// contain every one; TestCatalogMatchesSpecDocument compares the two.
const (
	// Sign-in to Faithful Directory.
	ActionAuthLogin     Action = "auth.login"
	ActionAuthLogout    Action = "auth.logout"
	ActionAuthStepUp    Action = "auth.step_up"
	ActionAuthFailure   Action = "auth.failure"
	ActionSessionRevoke Action = "session.revoke"
	ActionBreakGlassUse Action = "break_glass.use"

	// Identity lifecycle.
	ActionUserCreate         Action = "user.create"
	ActionUserUpdate         Action = "user.update"
	ActionUserDisable        Action = "user.disable"
	ActionUserEnable         Action = "user.enable"
	ActionUserDelete         Action = "user.delete"
	ActionUserUnlock         Action = "user.unlock"
	ActionUserPasswordReset  Action = "user.password.reset"
	ActionUserPasswordSet    Action = "user.password.set"
	ActionUserMFAReset       Action = "user.mfa.reset"
	ActionUserTAPIssue       Action = "user.tap.issue"
	ActionUserSessionsRevoke Action = "user.sessions.revoke"

	// Access.
	ActionGroupCreate       Action = "group.create"
	ActionGroupDelete       Action = "group.delete"
	ActionGroupMemberAdd    Action = "group.member.add"
	ActionGroupMemberRemove Action = "group.member.remove"
	ActionAccessRequest     Action = "access.request"
	ActionAccessDecision    Action = "access.decision"
	ActionAccessExpire      Action = "access.expire"
	ActionElevationGrant    Action = "elevation.grant"
	ActionElevationExpire   Action = "elevation.expire"
	ActionReviewDecision    Action = "review.decision"

	// Secrets (reads are logged).
	ActionSecretLAPSRead      Action = "secret.laps.read"
	ActionSecretBitLockerRead Action = "secret.bitlocker.read"
	ActionSecretRotate        Action = "secret.rotate"

	// Policy and change.
	ActionIntentCreate        Action = "intent.create"
	ActionIntentVersion       Action = "intent.version"
	ActionIntentDriftDetected Action = "intent.drift.detected"
	ActionFlightCreate        Action = "flight.create"
	ActionFlightStage         Action = "flight.stage"
	ActionFlightPromote       Action = "flight.promote"
	ActionFlightRollback      Action = "flight.rollback"
	ActionFlightHold          Action = "flight.hold"
	ActionFlightApprove       Action = "flight.approve"
	ActionFlightRelease       Action = "flight.release"
	ActionFlightResume        Action = "flight.resume"
	ActionFlightDeny          Action = "flight.deny"
	ActionFlightStep          Action = "flight.step"
	ActionFlightRollbackStart Action = "flight.rollback.start"
	ActionFlightRollbackCheck Action = "flight.rollback.verify"
	ActionFlightGate          Action = "flight.gate"
	ActionWorkflowChange      Action = "workflow.change"
	ActionWorkflowRun         Action = "workflow.run"

	// Directory drift.
	ActionDirectoryChangeExternal Action = "directory.change.external"
	ActionDirectoryChangeReverted Action = "directory.change.reverted"

	// Audit system.
	ActionAuditLogRead         Action = "audit.log.read"
	ActionAuditExport          Action = "audit.export"
	ActionAuditVerify          Action = "audit.verify"
	ActionAuditCheckpoint      Action = "audit.checkpoint"
	ActionAuditStart           Action = "audit.start"
	ActionAuditStop            Action = "audit.stop"
	ActionAuditDeliveryBacklog Action = "audit.delivery.backlog"
	ActionAuditRetentionPurge  Action = "audit.retention.purge"

	// Platform.
	ActionConfigChange    Action = "config.change"
	ActionConnectorChange Action = "connector.change"
	ActionRoleAssign      Action = "role.assign"
	ActionRoleRevoke      Action = "role.revoke"
	ActionCertRenew       Action = "cert.renew"
	ActionUpdateStart     Action = "update.start"
	ActionUpdateRollback  Action = "update.rollback"
	ActionBackupRun       Action = "backup.run"
	ActionRestoreRun      Action = "restore.run"
	ActionNodeStart       Action = "node.start"
	ActionNodeStop        Action = "node.stop"
	ActionTimeSyncLost    Action = "time.sync.lost"

	// Server runtime, emitted by internal/server. They are not in spec
	// section 4 yet (see extraActionsPendingSpec in catalog_test.go).
	ActionServerConfigLoad Action = "server.config.load"
	ActionServerStart      Action = "server.start"
	ActionServerStop       Action = "server.stop"
	ActionServerPanic      Action = "server.panic"
	ActionServerTLSReload  Action = "server.tls.reload"
	ActionRequestRejected  Action = "request.rejected"

	// Privacy requests.
	ActionPrivacyRequestAccess Action = "privacy.request.access"
	ActionPrivacyRequestDelete Action = "privacy.request.delete"
	ActionPrivacyRequestResult Action = "privacy.request.result"

	// Other directory objects.
	ActionObjectCreate Action = "object.create"
	ActionObjectUpdate Action = "object.update"
	ActionObjectDelete Action = "object.delete"
	ActionObjectMove   Action = "object.move"
	ActionGroupUpdate  Action = "group.update"

	// Credentials and factors.
	ActionUserPasswordChange      Action = "user.password.change"
	ActionUserMFAEnroll           Action = "user.mfa.enroll"
	ActionUserMFARemove           Action = "user.mfa.remove"
	ActionAPIKeyCreate            Action = "apikey.create"
	ActionAPIKeyRevoke            Action = "apikey.revoke"
	ActionAPIKeyRotate            Action = "apikey.rotate"
	ActionServiceAccountSecretRot Action = "service_account.secret.rotate"

	// Reads of sensitive data.
	ActionObjectRead      Action = "object.read"
	ActionDirectoryExport Action = "directory.export"

	// Audit system (more).
	ActionAuditPause              Action = "audit.pause"
	ActionAuditDestinationChange  Action = "audit.destination.change"
	ActionAuditProfileChange      Action = "audit.profile.change"
	ActionAuditReviewRecord       Action = "audit.review.record"
	ActionAuditAlertRaise         Action = "audit.alert.raise"
	ActionAuditLedgerWriteFailure Action = "audit.ledger.write_failure"
	ActionAuditCapacityWarning    Action = "audit.capacity.warning"
	ActionAuditTamperDetected     Action = "audit.tamper.detected"
	ActionAuditVerifyResult       Action = "audit.verify.result"
	ActionAuditKeyRotate          Action = "audit.key.rotate"
	ActionAuditLegalHoldSet       Action = "audit.legal_hold.set"
	ActionAuditLegalHoldRelease   Action = "audit.legal_hold.release"

	// Time and connectors.
	ActionTimeConfigChange      Action = "time.config.change"
	ActionTimeSyncRestored      Action = "time.sync.restored"
	ActionConnectorHealthFailed Action = "connector.health.failed"

	// Reviews and incidents.
	ActionReviewCampaignStart    Action = "review.campaign.start"
	ActionReviewCampaignComplete Action = "review.campaign.complete"
	ActionIncidentLink           Action = "incident.link"
)

// OCSF classes used by the catalog. Class numbers, activity numbers and
// required attributes are checked against the pinned schema (OCSFVersion) by
// TestCatalogOCSFMatchesSchemaFixture, which reads
// testdata/ocsf-1.3.0/classes.json and never consults this catalog. Where the
// pinned schema has no activity for an action, the entry uses activity 99
// (Other) with a descriptive caption.
type ocsfClass struct {
	uid  int
	name string
}

var (
	clsAccountChange  = ocsfClass{3001, "Account Change"}
	clsAuthentication = ocsfClass{3002, "Authentication"}
	clsAuthorizeSess  = ocsfClass{3003, "Authorize Session"}
	clsUserAccessMgmt = ocsfClass{3005, "User Access Management"}
	clsGroupMgmt      = ocsfClass{3006, "Group Management"}
	clsAppLifecycle   = ocsfClass{6002, "Application Lifecycle"}
	clsAPIActivity    = ocsfClass{6003, "API Activity"}
)

// Activity captions that many catalog entries share.
const (
	nameCreate = "Create"
	nameDelete = "Delete"
	nameUpdate = "Update"
)

type activity struct {
	id   int
	name string
}

// actOther is OCSF activity 99, whose caption is free text.
func actOther(name string) activity { return activity{99, name} }

var (
	automated  = []ActorType{ActorSystem, ActorWorkflow}
	systemOnly = []ActorType{ActorSystem}
	humanOrAPI = []ActorType{ActorUser, ActorService}
)

const (
	retStandard   = "standard"
	retPrivileged = "privileged"
	retPrivacy    = "privacy_request"
)

type specInput struct {
	action    Action
	group     string
	title     string
	class     ocsfClass
	act       activity
	severity  int
	purpose   string
	retention string
	rules     Rules
}

func (in specInput) spec() ActionSpec {
	ids := append([]string(nil), baselineControls...)
	ids = append(ids, groupControls[in.group]...)
	ids = append(ids, actionControls[in.action]...)
	if in.rules.DstRequired || in.rules.DurationRequired {
		ids = append(ids, additionalInfoControls...)
	}
	if in.rules.FailureRequired {
		ids = append(ids, failureControls...)
	}
	return ActionSpec{
		Action: in.action, Group: in.group, Title: in.title,
		ClassUID: in.class.uid, ClassName: in.class.name,
		ActivityID: in.act.id, ActivityName: in.act.name,
		Severity: in.severity, Purpose: in.purpose, RetentionClass: in.retention,
		Rules: in.rules, Compliance: ids,
	}
}

// remote marks an action that calls a directory or connector, so it must
// record where it went and how long it took.
func remote(r Rules) Rules {
	r.DstRequired, r.DurationRequired = true, true
	return r
}

// defaultSpecs returns the catalog of spec section 4. Required-field rules
// are per action; see Rules for the semantics.
func defaultSpecs() []ActionSpec {
	objTypes := []TargetType{TargetComputer, TargetOU, TargetGPO, TargetServiceAccount, TargetGMSA, TargetCertTemplate, TargetSetting}
	anyDirObj := append([]TargetType{TargetUser, TargetGroup}, objTypes...)
	members := []TargetType{TargetGroup, TargetUser, TargetComputer, TargetServiceAccount, TargetGMSA}
	userT := []TargetType{TargetUser}
	groupT := []TargetType{TargetGroup}
	secretT := []TargetType{TargetSecret}
	auditT := []TargetType{TargetAuditLog}
	settingT := []TargetType{TargetSetting}
	flightT := []TargetType{TargetFlight}
	intentT := []TargetType{TargetIntent}
	priv := []Classification{ClassPrivileged, ClassRegulated}

	in := []specInput{
		// Sign-in to Faithful Directory.
		{ActionAuthLogin, "auth", "Sign-in succeeded", clsAuthentication, activity{1, "Logon"}, SeverityInformational, PurposeSecurity, retStandard,
			Rules{ActorIsSubject: true, ActorTypes: humanOrAPI, Targets: TargetsOptional, TargetTypes: userT, Changes: ChangesForbidden}},
		{ActionAuthLogout, "auth", "Sign-out", clsAuthentication, activity{2, "Logoff"}, SeverityInformational, PurposeSecurity, retStandard,
			Rules{ActorIsSubject: true, ActorTypes: humanOrAPI, Targets: TargetsOptional, TargetTypes: userT, Changes: ChangesForbidden}},
		{ActionAuthStepUp, "auth", "Step-up authentication", clsAuthentication, actOther("Step Up"), SeverityInformational, PurposeSecurity, retStandard,
			Rules{ActorIsSubject: true, ActorTypes: humanOrAPI, Targets: TargetsOptional, TargetTypes: userT, Changes: ChangesForbidden}},
		{ActionAuthFailure, "auth", "Sign-in failed", clsAuthentication, activity{1, "Logon"}, SeverityMedium, PurposeSecurity, retStandard,
			Rules{ActorIsSubject: true, ActorTypes: humanOrAPI, Unauthenticated: true, Statuses: []Status{StatusFailure, StatusDenied}, Targets: TargetsOptional, TargetTypes: userT, Changes: ChangesForbidden}},
		{ActionSessionRevoke, "auth", "Session revoked", clsAuthentication, actOther("Session Revoke"), SeverityLow, PurposeSecurity, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: userT, Changes: ChangesForbidden}},
		{ActionBreakGlassUse, "auth", "Break-glass access used", clsAuthorizeSess, activity{1, "Assign Privileges"}, SeverityCritical, PurposeSecurity, retPrivileged,
			Rules{ActorIsSubject: true, ActorTypes: humanOrAPI, Targets: TargetsRequired, BreakGlass: true, JustificationRequired: true}},

		// Identity lifecycle.
		{ActionUserCreate, grpIdentity, "User created", clsAccountChange, activity{1, nameCreate}, SeverityLow, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: userT, Changes: ChangesRequired})},
		{ActionUserUpdate, grpIdentity, "User updated", clsAccountChange, actOther(nameUpdate), SeverityLow, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: userT, Changes: ChangesRequired})},
		{ActionUserDisable, grpIdentity, "User disabled", clsAccountChange, activity{5, "Disable"}, SeverityMedium, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: userT, Changes: ChangesRequired})},
		{ActionUserEnable, grpIdentity, "User enabled", clsAccountChange, activity{2, "Enable"}, SeverityLow, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: userT, Changes: ChangesRequired})},
		{ActionUserDelete, grpIdentity, "User deleted", clsAccountChange, activity{6, nameDelete}, SeverityMedium, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: userT})},
		{ActionUserUnlock, grpIdentity, "User unlocked", clsAccountChange, actOther("Unlock"), SeverityLow, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: userT, Changes: ChangesRequired, HelpDeskVerification: true})},
		{ActionUserSessionsRevoke, grpIdentity, "User sessions revoked", clsAuthentication, actOther("Sessions Revoke"), SeverityMedium, PurposeSecurity, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: userT, Changes: ChangesForbidden})},

		// Credentials and factors.
		{ActionUserPasswordReset, grpCredentials, "Password reset", clsAccountChange, activity{4, "Password Reset"}, SeverityMedium, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: userT, Changes: ChangesRequired, HelpDeskVerification: true})},
		{ActionUserPasswordSet, grpCredentials, "Password set", clsAccountChange, activity{3, "Password Change"}, SeverityMedium, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: userT, Changes: ChangesRequired})},
		{ActionUserPasswordChange, grpCredentials, "Password changed by the user", clsAccountChange, activity{3, "Password Change"}, SeverityLow, PurposeSecurity, retStandard,
			remote(Rules{ActorTypes: []ActorType{ActorUser}, Targets: TargetsRequired, TargetTypes: userT, Changes: ChangesRequired, SelfService: true})},
		{ActionUserMFAReset, grpCredentials, "MFA reset", clsAccountChange, actOther("MFA Factor Reset"), SeverityHigh, PurposeAccessManagement, retPrivileged,
			remote(Rules{Targets: TargetsRequired, TargetTypes: userT, HelpDeskVerification: true})},
		{ActionUserMFAEnroll, grpCredentials, "MFA factor enrolled", clsAccountChange, activity{10, "MFA Factor Enable"}, SeverityLow, PurposeSecurity, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: userT})},
		{ActionUserMFARemove, grpCredentials, "MFA factor removed", clsAccountChange, activity{11, "MFA Factor Disable"}, SeverityMedium, PurposeSecurity, retPrivileged,
			remote(Rules{Targets: TargetsRequired, TargetTypes: userT, HelpDeskVerification: true})},
		{ActionUserTAPIssue, grpCredentials, "Temporary access pass issued", clsAccountChange, actOther("Temporary Access Pass Issue"), SeverityHigh, PurposeAccessManagement, retPrivileged,
			remote(Rules{Targets: TargetsRequired, TargetTypes: userT, HelpDeskVerification: true})},
		{ActionAPIKeyCreate, grpCredentials, "API key created", clsAPIActivity, activity{1, nameCreate}, SeverityMedium, PurposeSecurity, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: secretT, SecretAction: true}},
		{ActionAPIKeyRevoke, grpCredentials, "API key revoked", clsAPIActivity, activity{4, nameDelete}, SeverityMedium, PurposeSecurity, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: secretT, SecretAction: true}},
		{ActionAPIKeyRotate, grpCredentials, "API key rotated", clsAPIActivity, activity{3, nameUpdate}, SeverityMedium, PurposeSecurity, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: secretT, Changes: ChangesRequired, SecretAction: true}},
		{ActionServiceAccountSecretRot, grpCredentials, "Service account secret rotated", clsAPIActivity, activity{3, nameUpdate}, SeverityHigh, PurposeSecurity, retPrivileged,
			remote(Rules{Targets: TargetsRequired, TargetTypes: []TargetType{TargetServiceAccount, TargetGMSA, TargetSecret}, Changes: ChangesRequired, SecretAction: true})},

		// Access.
		{ActionGroupCreate, grpAccess, "Group created", clsGroupMgmt, activity{6, nameCreate}, SeverityLow, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: groupT})},
		{ActionGroupDelete, grpAccess, "Group deleted", clsGroupMgmt, activity{5, nameDelete}, SeverityMedium, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: groupT})},
		{ActionGroupUpdate, grpAccess, "Group updated", clsGroupMgmt, actOther(nameUpdate), SeverityLow, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: groupT, Changes: ChangesRequired})},
		{ActionGroupMemberAdd, grpAccess, "Group member added", clsGroupMgmt, activity{3, "Add User"}, SeverityLow, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: members, RequireTargetTypes: groupT, Changes: ChangesRequired})},
		{ActionGroupMemberRemove, grpAccess, "Group member removed", clsGroupMgmt, activity{4, "Remove User"}, SeverityLow, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: members, RequireTargetTypes: groupT, Changes: ChangesRequired})},
		{ActionAccessRequest, grpAccess, "Access requested", clsUserAccessMgmt, actOther("Access Request"), SeverityInformational, PurposeAccessManagement, retStandard,
			Rules{ActorIsSubject: true, Targets: TargetsRequired, Changes: ChangesForbidden, JustificationRequired: true}},
		{ActionAccessDecision, grpAccess, "Access request decided", clsUserAccessMgmt, actOther("Access Decision"), SeverityLow, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, ApprovalsOnAllow: true}},
		{ActionAccessExpire, grpAccess, "Access expired", clsUserAccessMgmt, activity{2, "Revoke Privileges"}, SeverityLow, PurposeAccessManagement, retStandard,
			remote(Rules{ActorTypes: automated, Targets: TargetsRequired})},
		{ActionElevationGrant, grpAccess, "Privilege elevation granted", clsUserAccessMgmt, activity{1, "Assign Privileges"}, SeverityHigh, PurposeAccessManagement, retPrivileged,
			remote(Rules{Targets: TargetsRequired})},
		{ActionElevationExpire, grpAccess, "Privilege elevation expired", clsUserAccessMgmt, activity{2, "Revoke Privileges"}, SeverityLow, PurposeAccessManagement, retPrivileged,
			remote(Rules{ActorTypes: automated, Targets: TargetsRequired})},
		{ActionReviewDecision, grpAccess, "Access review decided", clsUserAccessMgmt, actOther("Access Review Decision"), SeverityLow, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired}},

		// Secrets.
		{ActionSecretLAPSRead, "secrets", "LAPS password read", clsAPIActivity, activity{2, "Read"}, SeverityHigh, PurposeSecurity, retPrivileged,
			remote(Rules{Targets: TargetsRequired, TargetTypes: secretT, Changes: ChangesForbidden, SecretAction: true})},
		{ActionSecretBitLockerRead, "secrets", "BitLocker recovery key read", clsAPIActivity, activity{2, "Read"}, SeverityHigh, PurposeSecurity, retPrivileged,
			remote(Rules{Targets: TargetsRequired, TargetTypes: secretT, Changes: ChangesForbidden, SecretAction: true})},
		{ActionSecretRotate, "secrets", "Secret rotated", clsAPIActivity, activity{3, nameUpdate}, SeverityMedium, PurposeSecurity, retPrivileged,
			remote(Rules{Targets: TargetsRequired, TargetTypes: secretT, Changes: ChangesRequired, SecretAction: true})},

		// Other directory objects.
		{ActionObjectCreate, grpObjects, "Directory object created", clsAPIActivity, activity{1, nameCreate}, SeverityLow, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: objTypes, Changes: ChangesRequired})},
		{ActionObjectUpdate, grpObjects, "Directory object updated", clsAPIActivity, activity{3, nameUpdate}, SeverityLow, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: objTypes, Changes: ChangesRequired})},
		{ActionObjectDelete, grpObjects, "Directory object deleted", clsAPIActivity, activity{4, nameDelete}, SeverityMedium, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: objTypes})},
		{ActionObjectMove, grpObjects, "Directory object moved", clsAPIActivity, actOther("Move"), SeverityLow, PurposeAccessManagement, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: objTypes, Changes: ChangesRequired})},

		// Reads of sensitive data.
		{ActionObjectRead, "reads", "Privileged or regulated object read", clsAPIActivity, activity{2, "Read"}, SeverityMedium, PurposeSecurity, retStandard,
			remote(Rules{Targets: TargetsRequired, TargetTypes: anyDirObj, Changes: ChangesForbidden, ClassifiedAny: priv})},
		{ActionDirectoryExport, "reads", "Directory data exported", clsAPIActivity, actOther("Export"), SeverityHigh, PurposeSecurity, retPrivileged,
			remote(Rules{ActorTypes: humanOrAPI, Targets: TargetsRequired, TargetTypes: anyDirObj, Changes: ChangesForbidden, BytesOutRequired: true})},

		// Policy and change.
		{ActionIntentCreate, grpPolicy, "Intent created", clsAPIActivity, activity{1, nameCreate}, SeverityLow, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: intentT}},
		{ActionIntentVersion, grpPolicy, "Intent version published", clsAPIActivity, activity{3, nameUpdate}, SeverityLow, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: intentT}},
		{ActionIntentDriftDetected, grpPolicy, "Intent drift detected", clsAPIActivity, actOther("Drift Detected"), SeverityHigh, PurposeSecurity, retStandard,
			Rules{ActorTypes: automated, Targets: TargetsRequired}},
		{ActionFlightCreate, grpPolicy, "Flight created", clsAPIActivity, activity{1, nameCreate}, SeverityLow, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: flightT, FlightRequired: true}},
		{ActionFlightStage, grpPolicy, "Flight stage changed", clsAPIActivity, actOther("Flight Stage"), SeverityLow, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: flightT, FlightRequired: true, FlightStageRequired: true}},
		{ActionFlightPromote, grpPolicy, "Flight promoted", clsAPIActivity, actOther("Flight Promote"), SeverityMedium, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: flightT, FlightRequired: true, FlightStageRequired: true}},
		{ActionFlightRollback, grpPolicy, "Flight rolled back", clsAPIActivity, actOther("Flight Rollback"), SeverityHigh, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: flightT, FlightRequired: true, FlightStageRequired: true}},
		{ActionFlightHold, grpPolicy, "Flight held", clsAPIActivity, actOther("Flight Hold"), SeverityMedium, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: flightT, FlightRequired: true}},
		{ActionFlightApprove, grpPolicy, "Flight approved", clsAPIActivity, activity{3, nameUpdate}, SeverityLow, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: flightT, FlightRequired: true, FlightStageRequired: true}},
		{ActionFlightRelease, grpPolicy, "Flight released from hold", clsAPIActivity, activity{3, nameUpdate}, SeverityLow, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: flightT, FlightRequired: true}},
		{ActionFlightResume, grpPolicy, "Flight resumed", clsAPIActivity, activity{3, nameUpdate}, SeverityLow, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: flightT, FlightRequired: true, FlightStageRequired: true}},
		{ActionFlightDeny, grpPolicy, "Flight denied", clsAPIActivity, actOther("Flight Deny"), SeverityMedium, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: flightT, FlightRequired: true, Statuses: []Status{StatusDenied}}},
		{ActionFlightStep, grpPolicy, "Flight step", clsAPIActivity, activity{3, nameUpdate}, SeverityLow, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: flightT, FlightRequired: true, FlightStageRequired: true,
				Statuses: []Status{StatusSuccess, StatusPending, StatusFailure}}},
		{ActionFlightRollbackStart, grpPolicy, "Flight rollback started", clsAPIActivity, actOther("Flight Rollback Start"), SeverityHigh, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: flightT, FlightRequired: true, FlightStageRequired: true, Statuses: []Status{StatusPending}}},
		{ActionFlightRollbackCheck, grpPolicy, "Flight rollback verified", clsAPIActivity, actOther("Flight Rollback Verify"), SeverityHigh, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: flightT, FlightRequired: true, FlightStageRequired: true, Statuses: []Status{StatusSuccess, StatusFailure}}},
		{ActionFlightGate, grpPolicy, "Flight gates evaluated", clsAPIActivity, activity{2, "Read"}, SeverityInformational, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: flightT, FlightRequired: true, FlightStageRequired: true, Statuses: []Status{StatusSuccess, StatusFailure}}},
		{ActionWorkflowChange, grpPolicy, "Workflow changed", clsAPIActivity, activity{3, nameUpdate}, SeverityMedium, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: []TargetType{TargetSetting, TargetIntent}, Changes: ChangesRequired}},
		{ActionWorkflowRun, grpPolicy, "Workflow run", clsAPIActivity, actOther("Workflow Run"), SeverityLow, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsOptional}},

		// Directory drift.
		{ActionDirectoryChangeExternal, "drift", "Directory change made outside Faithful Directory", clsAPIActivity, actOther("External Change Detected"), SeverityHigh, PurposeSecurity, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: anyDirObj, Changes: ChangesRequired, SrcOptional: true, DstRequired: true}},
		{ActionDirectoryChangeReverted, "drift", "External directory change reverted", clsAPIActivity, actOther("External Change Reverted"), SeverityMedium, PurposeSecurity, retStandard,
			remote(Rules{ActorTypes: automated, Targets: TargetsRequired, TargetTypes: anyDirObj, Changes: ChangesRequired})},

		// Audit system.
		{ActionAuditLogRead, grpAudit, "Audit log read", clsAPIActivity, activity{2, "Read"}, SeverityMedium, PurposeSecurity, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: auditT, Changes: ChangesForbidden}},
		{ActionAuditExport, grpAudit, "Audit log exported", clsAPIActivity, activity{2, "Read"}, SeverityHigh, PurposeSecurity, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: auditT, Changes: ChangesForbidden, BytesOutRequired: true}},
		{ActionAuditVerify, grpAudit, "Audit ledger verification requested", clsAPIActivity, actOther("Verify"), SeverityLow, PurposeSecurity, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: auditT, Changes: ChangesForbidden}},
		{ActionAuditVerifyResult, grpAudit, "Audit ledger verification result", clsAPIActivity, actOther("Verify Result"), SeverityLow, PurposeSecurity, retPrivileged,
			Rules{ActorTypes: automated, Targets: TargetsRequired, TargetTypes: auditT, Changes: ChangesForbidden}},
		{ActionAuditCheckpoint, grpAudit, "Audit checkpoint signed", clsAPIActivity, actOther("Checkpoint"), SeverityInformational, PurposeSecurity, retPrivileged,
			Rules{ActorTypes: automated, Targets: TargetsOptional, TargetTypes: auditT}},
		{ActionAuditStart, grpAudit, "Audit logging started", clsAppLifecycle, activity{3, "Start"}, SeverityLow, PurposeSecurity, retPrivileged,
			Rules{ActorTypes: systemOnly, Targets: TargetsOptional, TargetTypes: auditT}},
		{ActionAuditStop, grpAudit, "Audit logging stopped", clsAppLifecycle, activity{4, "Stop"}, SeverityHigh, PurposeSecurity, retPrivileged,
			Rules{ActorTypes: systemOnly, Targets: TargetsOptional, TargetTypes: auditT}},
		{ActionAuditPause, grpAudit, "Audit logging paused", clsAppLifecycle, actOther("Pause"), SeverityHigh, PurposeSecurity, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: auditT}},
		{ActionAuditDestinationChange, grpAudit, "Audit destination changed", clsAPIActivity, activity{3, nameUpdate}, SeverityMedium, PurposeSecurity, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: settingT, Changes: ChangesRequired}},
		{ActionAuditProfileChange, grpAudit, "Audit destination profile changed", clsAPIActivity, activity{3, nameUpdate}, SeverityMedium, PurposeSecurity, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: settingT, Changes: ChangesRequired}},
		{ActionAuditReviewRecord, grpAudit, "Audit log review recorded", clsAPIActivity, actOther("Log Review"), SeverityInformational, PurposeSecurity, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: auditT}},
		{ActionAuditAlertRaise, grpAudit, "Audit alert raised", clsAPIActivity, actOther("Alert"), SeverityHigh, PurposeSecurity, retPrivileged,
			Rules{ActorTypes: automated, Targets: TargetsOptional}},
		{ActionAuditLedgerWriteFailure, grpAudit, "Audit ledger write failure", clsAPIActivity, actOther("Ledger Write Failure"), SeverityCritical, PurposeSecurity, retPrivileged,
			Rules{ActorTypes: systemOnly, Targets: TargetsOptional, TargetTypes: auditT, FailureRequired: true}},
		{ActionAuditCapacityWarning, grpAudit, "Audit storage capacity warning", clsAPIActivity, actOther("Capacity Warning"), SeverityHigh, PurposeSecurity, retPrivileged,
			Rules{ActorTypes: systemOnly, Targets: TargetsOptional, TargetTypes: auditT}},
		{ActionAuditTamperDetected, grpAudit, "Audit tampering detected", clsAPIActivity, actOther("Tamper Detected"), SeverityCritical, PurposeSecurity, retPrivileged,
			Rules{ActorTypes: automated, Targets: TargetsRequired, TargetTypes: auditT, FailureRequired: true}},
		{ActionAuditDeliveryBacklog, grpAudit, "Audit delivery backlog", clsAPIActivity, actOther("Delivery Backlog"), SeverityHigh, PurposeSecurity, retPrivileged,
			Rules{ActorTypes: automated, Targets: TargetsOptional, FailureRequired: true}},
		{ActionAuditKeyRotate, grpAudit, "Audit signing key rotated", clsAPIActivity, activity{3, nameUpdate}, SeverityHigh, PurposeSecurity, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: secretT, SecretAction: true}},
		{ActionAuditLegalHoldSet, grpAudit, "Legal hold set", clsAPIActivity, actOther("Legal Hold Set"), SeverityHigh, PurposeLegalObligation, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: auditT, HoldRequired: true}},
		{ActionAuditLegalHoldRelease, grpAudit, "Legal hold released", clsAPIActivity, actOther("Legal Hold Release"), SeverityHigh, PurposeLegalObligation, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: auditT, HoldRequired: true}},
		{ActionAuditRetentionPurge, grpAudit, "Audit retention purge", clsAPIActivity, activity{4, nameDelete}, SeverityCritical, PurposeLegalObligation, retPrivileged,
			Rules{ActorTypes: automated, Targets: TargetsRequired, TargetTypes: auditT}},

		// Platform.
		{ActionConfigChange, grpPlatform, "Configuration changed", clsAPIActivity, activity{3, nameUpdate}, SeverityMedium, PurposeSecurity, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: settingT, Changes: ChangesRequired}},
		{ActionConnectorChange, grpPlatform, "Connector changed", clsAPIActivity, activity{3, nameUpdate}, SeverityMedium, PurposeSecurity, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: settingT, Changes: ChangesRequired}},
		{ActionRoleAssign, grpPlatform, "Role assigned", clsUserAccessMgmt, activity{1, "Assign Privileges"}, SeverityHigh, PurposeAccessManagement, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: []TargetType{TargetUser, TargetGroup, TargetServiceAccount}, Changes: ChangesRequired}},
		{ActionRoleRevoke, grpPlatform, "Role revoked", clsUserAccessMgmt, activity{2, "Revoke Privileges"}, SeverityMedium, PurposeAccessManagement, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: []TargetType{TargetUser, TargetGroup, TargetServiceAccount}, Changes: ChangesRequired}},
		{ActionCertRenew, grpPlatform, "Certificate renewed", clsAPIActivity, actOther("Certificate Renew"), SeverityLow, PurposeSecurity, retStandard,
			Rules{Targets: TargetsRequired, TargetTypes: []TargetType{TargetCertTemplate, TargetSetting, TargetComputer, TargetServiceAccount}}},
		{ActionUpdateStart, grpPlatform, "Update started", clsAppLifecycle, activity{8, nameUpdate}, SeverityMedium, PurposeSecurity, retStandard,
			Rules{Targets: TargetsOptional}},
		{ActionUpdateRollback, grpPlatform, "Update rolled back", clsAppLifecycle, actOther("Rollback"), SeverityHigh, PurposeSecurity, retStandard,
			Rules{Targets: TargetsOptional}},
		{ActionBackupRun, grpPlatform, "Backup run", clsAPIActivity, actOther("Backup"), SeverityLow, PurposeSecurity, retStandard,
			Rules{Targets: TargetsOptional}},
		{ActionRestoreRun, grpPlatform, "Restore run", clsAPIActivity, actOther("Restore"), SeverityHigh, PurposeSecurity, retPrivileged,
			Rules{Targets: TargetsOptional}},
		{ActionNodeStart, grpPlatform, "Node started", clsAppLifecycle, activity{3, "Start"}, SeverityLow, PurposeSecurity, retStandard,
			Rules{ActorTypes: systemOnly, Targets: TargetsOptional}},
		{ActionNodeStop, grpPlatform, "Node stopped", clsAppLifecycle, activity{4, "Stop"}, SeverityMedium, PurposeSecurity, retStandard,
			Rules{ActorTypes: systemOnly, Targets: TargetsOptional}},

		// Server runtime. The actor is the server process itself, so these use
		// the system actor. request.rejected is the exception: it happens before
		// authentication, so its actor is the anonymous caller (AnonymousActor).
		{ActionServerConfigLoad, grpPlatform, "Server configuration loaded", clsAppLifecycle, actOther("Config Load"), SeverityLow, PurposeSecurity, retStandard,
			Rules{ActorTypes: systemOnly, Targets: TargetsOptional, TargetTypes: settingT}},
		{ActionServerStart, grpPlatform, "Server started", clsAppLifecycle, activity{3, "Start"}, SeverityLow, PurposeSecurity, retStandard,
			Rules{ActorTypes: systemOnly, Targets: TargetsOptional}},
		{ActionServerStop, grpPlatform, "Server stopped", clsAppLifecycle, activity{4, "Stop"}, SeverityMedium, PurposeSecurity, retStandard,
			Rules{ActorTypes: systemOnly, Targets: TargetsOptional}},
		{ActionServerPanic, grpPlatform, "Request handler panic recovered", clsAppLifecycle, actOther("Panic"), SeverityHigh, PurposeSecurity, retStandard,
			Rules{ActorTypes: systemOnly, Statuses: []Status{StatusFailure}, Targets: TargetsOptional}},
		{ActionServerTLSReload, grpPlatform, "Server TLS certificate reloaded", clsAppLifecycle, actOther("TLS Reload"), SeverityLow, PurposeSecurity, retStandard,
			Rules{ActorTypes: systemOnly, Statuses: []Status{StatusSuccess, StatusFailure}, Targets: TargetsOptional, TargetTypes: settingT}},
		{ActionRequestRejected, grpRequest, "Request rejected before processing", clsAPIActivity, actOther("Request Rejected"), SeverityLow, PurposeSecurity, retStandard,
			Rules{ActorTypes: humanOrAPI, Unauthenticated: true, Statuses: []Status{StatusDenied, StatusFailure}, Targets: TargetsOptional}},

		// Time and connectors.
		{ActionTimeSyncLost, "time", "Time synchronization lost", clsAPIActivity, actOther("Time Sync Lost"), SeverityHigh, PurposeSecurity, retStandard,
			Rules{ActorTypes: systemOnly, Targets: TargetsOptional, FailureRequired: true}},
		{ActionTimeSyncRestored, "time", "Time synchronization restored", clsAPIActivity, actOther("Time Sync Restored"), SeverityLow, PurposeSecurity, retStandard,
			Rules{ActorTypes: systemOnly, Targets: TargetsOptional, FailureRequired: true, RestoredRequired: true}},
		{ActionTimeConfigChange, "time", "Time configuration changed", clsAPIActivity, activity{3, nameUpdate}, SeverityHigh, PurposeSecurity, retPrivileged,
			Rules{Targets: TargetsRequired, TargetTypes: settingT, Changes: ChangesRequired}},
		{ActionConnectorHealthFailed, grpPlatform, "Connector health check failed", clsAPIActivity, actOther("Connector Health Failed"), SeverityHigh, PurposeSecurity, retStandard,
			Rules{ActorTypes: automated, Targets: TargetsRequired, TargetTypes: settingT, FailureRequired: true, DstRequired: true}},

		// Reviews and incidents.
		{ActionReviewCampaignStart, "review", "Access review campaign started", clsUserAccessMgmt, actOther("Review Campaign Start"), SeverityLow, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired}},
		{ActionReviewCampaignComplete, "review", "Access review campaign completed", clsUserAccessMgmt, actOther("Review Campaign Complete"), SeverityLow, PurposeAccessManagement, retStandard,
			Rules{Targets: TargetsRequired}},
		{ActionIncidentLink, "review", "Event linked to an incident", clsAPIActivity, actOther("Incident Link"), SeverityMedium, PurposeSecurity, retStandard,
			Rules{ActorTypes: humanOrAPI, Targets: TargetsOptional, IncidentRequired: true}},

		// Privacy requests.
		{ActionPrivacyRequestAccess, grpPrivacy, "Data subject access request", clsAPIActivity, actOther("Data Subject Access Request"), SeverityLow, PurposeLegalObligation, retPrivacy,
			Rules{Targets: TargetsRequired, TargetTypes: userT, Changes: ChangesForbidden, DataSubjectsRequired: true, PrivacyRequest: PrivacyAccess, RetentionLocked: true}},
		{ActionPrivacyRequestDelete, grpPrivacy, "Data subject deletion request", clsAPIActivity, actOther("Data Subject Deletion Request"), SeverityMedium, PurposeLegalObligation, retPrivacy,
			Rules{Targets: TargetsRequired, TargetTypes: userT, DataSubjectsRequired: true, PrivacyRequest: PrivacyDelete, RetentionLocked: true}},
		{ActionPrivacyRequestResult, grpPrivacy, "Data subject request result", clsAPIActivity, actOther("Data Subject Request Result"), SeverityLow, PurposeLegalObligation, retPrivacy,
			Rules{Targets: TargetsRequired, TargetTypes: userT, DataSubjectsRequired: true, PrivacyRequest: "any", RetentionLocked: true}},
	}
	out := make([]ActionSpec, len(in))
	for i, s := range in {
		out[i] = s.spec()
	}
	return out
}

// DefaultSecretAttributes returns the directory attributes that hold secrets.
// Changes to these attributes are always redacted.
func DefaultSecretAttributes() []string {
	return []string{
		"unicodePwd", "userPassword", "dBCSPwd", "ntPwdHistory", "lmPwdHistory",
		"supplementalCredentials", "ms-Mcs-AdmPwd", "msLAPS-Password",
		"msLAPS-EncryptedPassword", "msLAPS-EncryptedPasswordHistory",
		"msLAPS-EncryptedDSRMPassword", "msLAPS-EncryptedDSRMPasswordHistory",
		"msFVE-RecoveryPassword", "msFVE-KeyPackage", "msFVE-RecoveryGuid",
		"msDS-ManagedPassword", "msDS-ManagedPasswordId", "msDS-ManagedPasswordPreviousId",
		"msDS-KeyCredentialLink", "msTPM-OwnerInformation", "msTPM-TpmInformationForComputer",
		"password", "passwordProfile", "credentials",
		// Inter-forest trust passwords, LSA secret objects, PKCS#12 bundles
		// (private keys) and Entra temporary access passes.
		"trustAuthIncoming", "trustAuthOutgoing", "initialAuthIncoming", "initialAuthOutgoing",
		"currentValue", "priorValue", "userPKCS12", "temporaryAccessPass",
	}
}
