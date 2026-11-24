// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"regexp"
	"strings"
)

// PENDING VERIFICATION.
//
// Every control identifier, title and action mapping in this file is a working
// copy of docs/compliance/audit-logging-requirements.md section 10, which is
// itself marked partly unverified. Nobody has checked the identifiers against
// the official framework text. They are data on purpose: correct them here, in
// this one file, and the catalog, tests and encoders follow. Faithful
// Directory supports these requirements; it does not make an organization
// compliant.

// Control IDs that many catalog entries share.
const (
	ctlPCIAdminActions     = "PCI-DSS-4.0.1:10.2.1.2"
	ctlPCIAccountChanges   = "PCI-DSS-4.0.1:10.2.1.5"
	ctlPCILogStartStop     = "PCI-DSS-4.0.1:10.2.1.6"
	ctlPCIChangeDetection  = "PCI-DSS-4.0.1:10.3.4"
	ctlPCIFailureDetection = "PCI-DSS-4.0.1:10.7.2"
	ctlSOXITGC             = "SOX-PCAOB-AS2201:B28"
	ctlSOC2CC61            = "SOC2-TSC-2017r2022:CC6.1"
	ctlSOC2CC63            = "SOC2-TSC-2017r2022:CC6.3"
	ctlSOC2CC81            = "SOC2-TSC-2017r2022:CC8.1"
	ctlNISTAU93            = "NIST-800-53r5:AU-9(3)"
	ctlNISTAU94            = "NIST-800-53r5:AU-9(4)"
	ctlCJISAU2             = "CJIS-6.1:AU-2"
)

// Catalog groups. A group selects the controls every action in it supports.
const (
	grpIdentity    = "identity"
	grpCredentials = "credentials"
	grpAccess      = "access"
	grpPolicy      = "policy"
	grpObjects     = "objects"
	grpAudit       = "audit"
	grpPlatform    = "platform"
	grpRequest     = "request"
	grpPrivacy     = "privacy"
)

// Control describes one framework requirement that audit events can support.
type Control struct {
	// ID is "<framework>:<reference>", for example "NIST-800-53r5:AU-2".
	ID string
	// Title is a short working description in our own words, not a quotation.
	Title string
	// Verified is false until a person has checked the ID against the source.
	Verified bool
}

// controlTable is the single source of truth for known control IDs. Order
// follows the research document so the two can be diffed.
var controlTable = []Control{
	{"PCI-DSS-4.0.1:10.2.1", "Audit logs enabled and active on all components", false},
	{"PCI-DSS-4.0.1:10.2.1.1", "Log individual user access to cardholder data", false},
	{ctlPCIAdminActions, "Log all actions by administrative access", false},
	{"PCI-DSS-4.0.1:10.2.1.3", "Log access to audit logs", false},
	{"PCI-DSS-4.0.1:10.2.1.4", "Log invalid logical access attempts", false},
	{ctlPCIAccountChanges, "Log credential changes, account creation, privilege elevation", false},
	{ctlPCILogStartStop, "Log start, stop, pause of audit logs", false},
	{"PCI-DSS-4.0.1:10.2.1.7", "Log creation and deletion of system-level objects", false},
	{"PCI-DSS-4.0.1:10.2.2", "Required content of each log entry", false},
	{"PCI-DSS-4.0.1:10.3.1", "Restrict read access to audit logs", false},
	{"PCI-DSS-4.0.1:10.3.2", "Protect audit logs from modification", false},
	{"PCI-DSS-4.0.1:10.3.3", "Back up logs to secure central location", false},
	{ctlPCIChangeDetection, "Change detection on audit logs", false},
	{"PCI-DSS-4.0.1:10.4.1", "Review key-system logs at least daily", false},
	{"PCI-DSS-4.0.1:10.4.1.1", "Automated log review mechanisms", false},
	{"PCI-DSS-4.0.1:10.4.2", "Periodic review of other components", false},
	{"PCI-DSS-4.0.1:10.4.3", "Address exceptions and anomalies", false},
	{"PCI-DSS-4.0.1:10.5.1", "Retain 12 months, 3 months immediately available", false},
	{"PCI-DSS-4.0.1:10.6.1", "Synchronize system clocks", false},
	{"PCI-DSS-4.0.1:10.6.2", "Use designated time sources", false},
	{"PCI-DSS-4.0.1:10.6.3", "Restrict and log time-setting changes", false},
	{ctlPCIFailureDetection, "Detect and alert on failure of critical security controls", false},
	{"PCI-DSS-4.0.1:10.7.3", "Respond to failures of critical security controls", false},
	{ctlSOXITGC, "ITGC reliance: program change, access, operations controls", false},
	{"SOX-PCAOB-AS2201:47", "Reliability of automated controls depends on ITGCs", false},
	{"SOX-SEC-S-X:2-06", "Auditor workpaper retention, 7 years", false},
	{"SOX-SEC-802:18USC1519", "No alteration or destruction of records to obstruct", false},
	{ctlSOC2CC61, "Logical access security", false},
	{"SOC2-TSC-2017r2022:CC6.2", "User registration and authorization", false},
	{ctlSOC2CC63, "Access changes and removal", false},
	{"SOC2-TSC-2017r2022:CC6.8", "Detect or prevent unauthorized software", false},
	{"SOC2-TSC-2017r2022:CC7.1", "Detect configuration changes", false},
	{"SOC2-TSC-2017r2022:CC7.2", "Monitor for anomalies", false},
	{"SOC2-TSC-2017r2022:CC7.3", "Evaluate security events", false},
	{"SOC2-TSC-2017r2022:CC7.4", "Incident response", false},
	{ctlSOC2CC81, "Change management", false},
	{"HIPAA-SR:164.308(a)(1)(ii)(D)", "Review of information system activity", false},
	{"HIPAA-SR:164.308(a)(5)(ii)(C)", "Log-in monitoring", false},
	{"HIPAA-SR:164.312(a)(2)(i)", "Unique user identification", false},
	{"HIPAA-SR:164.312(b)", "Audit controls", false},
	{"HIPAA-SR:164.312(c)(1)", "Integrity of ePHI", false},
	{"HIPAA-SR:164.312(d)", "Person or entity authentication", false},
	{"HIPAA-SR:164.316(b)(2)(i)", "6-year documentation retention", false},
	{"GDPR-2016-679:Art.5(1)(c)", "Data minimisation", false},
	{"GDPR-2016-679:Art.5(1)(e)", "Storage limitation", false},
	{"GDPR-2016-679:Art.5(1)(f)", "Integrity and confidentiality", false},
	{"GDPR-2016-679:Art.30", "Records of processing", false},
	{"GDPR-2016-679:Art.32", "Security of processing", false},
	{"GDPR-2016-679:Art.33", "Breach notification and breach records", false},
	{"CCPA-2026:1798.100(c)", "Necessary and proportionate collection and retention", false},
	{"CCPA-2026:1798.105(d)", "Deletion exceptions (security, legal obligation, legal claims)", false},
	{"CPPA-REGS-2026:7101", "Keep consumer request records 24 months", false},
	{"CPPA-REGS-2026:7122(g)", "Keep cybersecurity audit documents 5 years", false},
	{"CPPA-REGS-2026:7123", "Cybersecurity audit scope including audit log management", false},
	{"NIST-800-53r5:AU-2", "Event logging", false},
	{"NIST-800-53r5:AU-3", "Content of audit records", false},
	{"NIST-800-53r5:AU-3(1)", "Additional audit information", false},
	{"NIST-800-53r5:AU-4", "Audit log storage capacity", false},
	{"NIST-800-53r5:AU-5", "Response to logging failures", false},
	{"NIST-800-53r5:AU-6", "Audit record review, analysis, reporting", false},
	{"NIST-800-53r5:AU-8", "Time stamps", false},
	{"NIST-800-53r5:AU-9", "Protection of audit information", false},
	{"NIST-800-53r5:AU-9(2)", "Store on separate system", false},
	{ctlNISTAU93, "Cryptographic protection", false},
	{ctlNISTAU94, "Limit management to privileged subset", false},
	{"NIST-800-53r5:AU-10", "Non-repudiation", false},
	{"NIST-800-53r5:AU-11", "Audit record retention", false},
	{"NIST-800-53r5:AU-12", "Audit record generation", false},
	{"NIST-800-171r3:03.03.01", "Event logging", false},
	{"NIST-800-171r3:03.03.02", "Audit record content", false},
	{"NIST-800-171r3:03.03.03", "Audit record generation and retention", false},
	{"NIST-800-171r3:03.03.04", "Response to logging process failures", false},
	{"NIST-800-171r3:03.03.05", "Review, analysis, reporting", false},
	{"NIST-800-171r3:03.03.06", "Reduction and report generation", false},
	{"NIST-800-171r3:03.03.07", "Time stamps", false},
	{"NIST-800-171r3:03.03.08", "Protection of audit information", false},
	{"CMMC-L2-800-171r2:3.3.1", "Create and retain audit logs (Rev 2 numbering; unverified)", false},
	{"ISO-27001-2022:A.8.15", "Logging", false},
	{"ISO-27001-2022:A.8.16", "Monitoring activities", false},
	{"ISO-27001-2022:A.8.17", "Clock synchronization", false},
	{"ISO-27001-2022:A.5.28", "Collection of evidence", false},
	{"NYDFS-500-2023:500.6(a)", "Audit trail systems", false},
	{"NYDFS-500-2023:500.6(b)", "Keep audit trail records 5 years", false},
	{ctlCJISAU2, "Event logging", false},
	{"CJIS-6.1:AU-3", "Content of audit records", false},
	{"CJIS-6.1:AU-3(1)", "Additional audit information", false},
	{"CJIS-6.1:AU-3(3)", "Limit personal information in audit records", false},
	{"CJIS-6.1:AU-5", "Alert within 1 hour of logging failure", false},
	{"CJIS-6.1:AU-6", "Review weekly", false},
	{"CJIS-6.1:AU-8", "Time stamps, hundredths of a second, UTC", false},
	{"CJIS-6.1:AU-9", "Protect audit information", false},
	{"CJIS-6.1:AU-9(4)", "Limit management to audit and security admins", false},
	{"CJIS-6.1:AU-11", "Retain at least 1 year", false},
	{"CJIS-6.1:AU-12", "Audit record generation", false},
}

// controlIDRe accepts "<framework>:<reference>". The framework part is words
// joined by '-' that start with a capital letter; the reference is letters,
// digits and the punctuation the frameworks use, such as 10.2.1.2,
// 164.308(a)(1)(ii)(D) and AU-3(1).
var controlIDRe = regexp.MustCompile(`^[A-Z][A-Za-z0-9]*(?:-[A-Za-z0-9.]+)*:[A-Za-z0-9][A-Za-z0-9._()-]*$`)

// ValidControlID reports whether id is well formed. It does not check the id
// against the control table; use KnownControl for that.
func ValidControlID(id string) bool { return controlIDRe.MatchString(id) }

// KnownControl returns the control table entry for id.
func KnownControl(id string) (Control, bool) {
	for _, c := range controlTable {
		if c.ID == id {
			return c, true
		}
	}
	return Control{}, false
}

// Controls returns a copy of the control table.
func Controls() []Control { return append([]Control(nil), controlTable...) }

// ControlFramework returns the framework part of a control ID.
func ControlFramework(id string) string {
	fw, _, _ := strings.Cut(id, ":")
	return fw
}

// baselineControls apply to every action: they ask that security events be
// logged with who, what, when, where and outcome (research matrix section 4).
var baselineControls = []string{
	"PCI-DSS-4.0.1:10.2.2",
	"NIST-800-53r5:AU-2",
	"NIST-800-53r5:AU-3",
	"NIST-800-171r3:03.03.02",
	"ISO-27001-2022:A.8.15",
	"CJIS-6.1:AU-3",
	"HIPAA-SR:164.312(b)",
	"NYDFS-500-2023:500.6(a)",
	"SOC2-TSC-2017r2022:CC7.2",
}

// additionalInfoControls apply to actions that record a destination and a
// duration (spec section 2, dst_endpoint and duration_ms).
var additionalInfoControls = []string{"NIST-800-53r5:AU-3(1)", "CJIS-6.1:AU-3(1)"}

// failureControls apply to failures of the logging system and other critical
// security controls.
var failureControls = []string{
	ctlPCIFailureDetection, "PCI-DSS-4.0.1:10.7.3", "NIST-800-53r5:AU-5",
	"NIST-800-171r3:03.03.04", "CJIS-6.1:AU-5",
}

// groupControls add controls per catalog group.
var groupControls = map[string][]string{
	"auth": {ctlSOC2CC61, "HIPAA-SR:164.308(a)(5)(ii)(C)", ctlCJISAU2},
	grpIdentity: {
		ctlPCIAccountChanges, ctlPCIAdminActions, ctlSOC2CC61,
		"SOC2-TSC-2017r2022:CC6.2", ctlSOXITGC,
	},
	grpCredentials: {
		ctlPCIAccountChanges, ctlCJISAU2, ctlSOC2CC61, "HIPAA-SR:164.312(d)",
	},
	grpAccess: {
		ctlPCIAccountChanges, "SOC2-TSC-2017r2022:CC6.2", ctlSOC2CC63, ctlSOXITGC,
	},
	"secrets":   {ctlSOC2CC61, ctlPCIAdminActions},
	grpPolicy:   {ctlSOC2CC81, ctlSOXITGC, ctlPCIAdminActions},
	"drift":     {"SOC2-TSC-2017r2022:CC7.1", ctlSOC2CC81},
	grpObjects:  {"PCI-DSS-4.0.1:10.2.1.7", ctlPCIAdminActions, ctlSOC2CC81},
	"reads":     {"PCI-DSS-4.0.1:10.2.1.1", ctlCJISAU2},
	grpAudit:    {"NIST-800-53r5:AU-9", "PCI-DSS-4.0.1:10.3.2"},
	grpPlatform: {ctlSOC2CC81, ctlSOXITGC},
	grpRequest:  {"PCI-DSS-4.0.1:10.2.1.4", ctlSOC2CC61},
	"time":      {"PCI-DSS-4.0.1:10.6.1", "NIST-800-53r5:AU-8", "NIST-800-171r3:03.03.07", "ISO-27001-2022:A.8.17", "CJIS-6.1:AU-8"},
	grpPrivacy:  {"CPPA-REGS-2026:7101", "GDPR-2016-679:Art.30"},
	"review":    {ctlSOXITGC, ctlSOC2CC63},
}

// actionControls add controls for individual actions.
var actionControls = map[Action][]string{
	ActionAuthLogin:   {"HIPAA-SR:164.312(d)"},
	ActionAuthFailure: {"PCI-DSS-4.0.1:10.2.1.4"},
	ActionServerPanic: {"SOC2-TSC-2017r2022:CC7.3"},
	ActionBreakGlassUse: {
		ctlPCIAdminActions, ctlPCIAccountChanges, ctlSOXITGC,
	},
	ActionElevationGrant:      {ctlCJISAU2},
	ActionRoleAssign:          {ctlPCIAccountChanges, ctlSOC2CC63, ctlCJISAU2},
	ActionRoleRevoke:          {ctlPCIAccountChanges, ctlSOC2CC63, ctlCJISAU2},
	ActionIntentDriftDetected: {"SOC2-TSC-2017r2022:CC7.1"},

	ActionAuditLogRead:      {"PCI-DSS-4.0.1:10.2.1.3", ctlCJISAU2, ctlNISTAU94},
	ActionAuditExport:       {"PCI-DSS-4.0.1:10.2.1.3", ctlCJISAU2, ctlNISTAU94},
	ActionAuditVerify:       {ctlPCIChangeDetection, ctlNISTAU93},
	ActionAuditVerifyResult: {ctlPCIChangeDetection, ctlNISTAU93},
	ActionAuditCheckpoint: {
		ctlPCIChangeDetection, ctlNISTAU93, "NIST-800-53r5:AU-10",
	},
	ActionAuditStart:              {"PCI-DSS-4.0.1:10.2.1", ctlPCILogStartStop},
	ActionAuditStop:               {"PCI-DSS-4.0.1:10.2.1", ctlPCILogStartStop},
	ActionAuditPause:              {"PCI-DSS-4.0.1:10.2.1", ctlPCILogStartStop, ctlNISTAU94},
	ActionAuditDestinationChange:  {ctlPCILogStartStop, ctlNISTAU94, "PCI-DSS-4.0.1:10.3.3"},
	ActionAuditProfileChange:      {ctlPCILogStartStop, ctlNISTAU94},
	ActionAuditDeliveryBacklog:    {ctlPCIFailureDetection, "NIST-800-53r5:AU-4"},
	ActionAuditLedgerWriteFailure: {ctlPCIFailureDetection, "NIST-800-53r5:AU-4"},
	ActionAuditCapacityWarning:    {"NIST-800-53r5:AU-4", ctlPCIFailureDetection},
	ActionAuditTamperDetected: {
		ctlPCIChangeDetection, ctlPCIFailureDetection, "NIST-800-53r5:AU-9", "CJIS-6.1:AU-9",
	},
	ActionAuditReviewRecord: {
		"PCI-DSS-4.0.1:10.4.1", "PCI-DSS-4.0.1:10.4.2", "PCI-DSS-4.0.1:10.4.3",
		"HIPAA-SR:164.308(a)(1)(ii)(D)", "NIST-800-53r5:AU-6", "NIST-800-171r3:03.03.05",
		"CJIS-6.1:AU-6", "ISO-27001-2022:A.8.16",
	},
	ActionAuditAlertRaise: {
		"PCI-DSS-4.0.1:10.4.1.1", "PCI-DSS-4.0.1:10.4.3", "NIST-800-53r5:AU-6",
		"ISO-27001-2022:A.8.16", "SOC2-TSC-2017r2022:CC7.3",
	},
	ActionAuditKeyRotate: {ctlNISTAU93, "GDPR-2016-679:Art.32"},
	ActionAuditLegalHoldSet: {
		"SOX-SEC-802:18USC1519", "GDPR-2016-679:Art.5(1)(e)", "NIST-800-53r5:AU-11",
	},
	ActionAuditLegalHoldRelease: {
		"SOX-SEC-802:18USC1519", "GDPR-2016-679:Art.5(1)(e)", "NIST-800-53r5:AU-11",
	},
	ActionAuditRetentionPurge: {
		"NIST-800-53r5:AU-11", "PCI-DSS-4.0.1:10.5.1", "NYDFS-500-2023:500.6(b)",
		"HIPAA-SR:164.316(b)(2)(i)", "CJIS-6.1:AU-11", "GDPR-2016-679:Art.5(1)(e)",
		"SOX-SEC-S-X:2-06",
	},
	ActionTimeSyncLost:     {"PCI-DSS-4.0.1:10.6.2"},
	ActionTimeSyncRestored: {"PCI-DSS-4.0.1:10.6.2"},
	ActionTimeConfigChange: {"PCI-DSS-4.0.1:10.6.2", "PCI-DSS-4.0.1:10.6.3"},
	ActionIncidentLink:     {"SOC2-TSC-2017r2022:CC7.3", "SOC2-TSC-2017r2022:CC7.4", "GDPR-2016-679:Art.33"},
}
