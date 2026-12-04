# Audit logging requirements matrix

- Status: **[DRAFTED]** 2026-11-22. Research input for [audit events schema `fd.audit.v1`](../architecture/audit-events.md).
- Field and action names below come from that draft. Where a name is not in the draft, it is marked **LACKS** or proposed in section 9.

## 1. Purpose and limits

Faithful Directory is designed to manage Active Directory, Okta and Entra ID, and to log every administrator, help desk, self-service and platform action. Phase 0 does not connect to any directory, and the tables below describe the planned design. The owner wants verbose audit logging that meets at least the baseline audit-logging requirements of ten common frameworks. This file maps those requirements to the draft schema and lists what is missing.

Read this first:

- PCI DSS, ISO/IEC, SOC 2, CJIS and CIS are names and marks of their owners (PCI Security Standards Council, ISO and IEC, AICPA, the FBI CJIS Division and the Center for Internet Security). Faithful Oversight is not affiliated with or endorsed by them.
- Faithful Directory **supports** these requirements. It does **not** make an organization compliant. Compliance depends on how the customer deploys, configures and operates it, and on scope the customer controls.
- This is **not legal advice**. Customers must confirm obligations with their own counsel, auditor, or assessor.
- Licensed standards (PCI DSS, ISO/IEC 27001 and 27002) are referenced by requirement number in paraphrased wording. They are not quoted at length.
- Anything that could not be confirmed from a primary or authoritative source is marked **[UNVERIFIED]**. Do not rely on those rows until checked.
- Research date: 2026-11-22. Versions in force are listed in section 2.

### 1.1 Is a different framework more common than one of the ten?

The ten requested frameworks are all reasonable. Two others come up often and are worth adding later, namely **FedRAMP** (it inherits the NIST SP 800-53 AU family already covered here) and **ISO/IEC 27701 / state privacy laws other than California** (they share the GDPR and CCPA logic). No change is needed to the schema for them. **[UNVERIFIED]** as a popularity claim; it is the authors' judgment.

## 2. Versions in force on 2026-11-22

| Framework | Version in force | Evidence |
|---|---|---|
| PCI DSS | v4.0.1 (June 2024). All v4.0 future-dated requirements have been mandatory since 2025-03-31. | PCI DSS v4.0.1 (PCI Security Standards Council, [Document Library](https://www.pcisecuritystandards.org/document_library/)); [PCI SSC blog](https://blog.pcisecuritystandards.org/now-is-the-time-for-organizations-to-adopt-the-future-dated-requirements-of-pci-dss-v4-x). No newer version was found. |
| SOX / PCAOB | AS 2201 and AS 1215 (current PCAOB standards); SEC Reg. S-X Rule 2-06 | [PCAOB AS 2201](https://pcaobus.org/oversight/standards/auditing-standards/details/AS2201); [SEC press release 2003-11](https://www.sec.gov/news/press/2003-11.htm) |
| SOC 2 | AICPA 2017 Trust Services Criteria, revised points of focus (2022) | Criterion numbers from the AICPA TSC. Full text is behind a paywall and was not retrieved. **[UNVERIFIED]** wording |
| HIPAA Security Rule | 45 CFR 164.302-318 as in force. The January 2025 NPRM is **not final**. HHS regulatory agenda now projects final action around July 2027. | [eCFR 164.312](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C/section-164.312); [Fierce Healthcare](https://www.fiercehealthcare.com/health-tech/feds-push-back-hipaa-security-rule-overhaul-july-2027) |
| GDPR | Regulation (EU) 2016/679 | [EUR-Lex](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32016R0679) |
| CCPA/CPRA and CPPA regulations | Statute as amended (compiled text effective 2026-01-01). Updated regulations (cybersecurity audits, risk assessments, ADMT) approved and **effective 2026-01-01**, with later compliance dates. | [CPPA announcement](https://www.cppa.ca.gov/announcements/2025/20250923.html); [statute PDF](https://cppa.ca.gov/regulations/pdf/ccpa_statute_eff_20260101.pdf) |
| NIST SP 800-53 | Rev 5, Release 5.2.0 (2025-08-27). No Rev 6 was found. | [NIST news](https://csrc.nist.gov/news/2025/nist-releases-revision-to-sp-800-53-controls) |
| NIST SP 800-171 / CMMC | SP 800-171 Rev 3 (May 2024). CMMC Level 2 is defined against Rev 2 practices (110 requirements). The CMMC acquisition rule took effect 2025-11-10 and phases in over three years. | [NIST SP 800-171r3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-171r3.pdf); [KPMG alert](https://kpmg.com/us/en/articles/2025/cybersecurity-dod-final-rule-on-cmmc-contract-requirements-reg-alert.html). The Rev 2 basis for Level 2 is **[UNVERIFIED]** here (the eCFR fetch of 32 CFR 170.14 failed). |
| ISO/IEC 27001 | 27001:2022, Annex A controls 8.15, 8.16, 8.17, 5.28; 27002:2022 guidance | [ISMS.online summary of 8.15](https://www.isms.online/iso-27001/annex-a-2022/8-15-logging-2022/) (secondary; the standard is licensed) |
| NYDFS | 23 NYCRR Part 500 as amended 2023 (Second Amendment) | [Cornell LII 500.6](https://www.law.cornell.edu/regulations/new-york/23-NYCRR-500.6) |
| FBI CJIS Security Policy | **v6.1, dated 2026-06-25** (v6.0 was 2024-12-27) | [SC Media](https://www.scworld.com/brief/fbi-cjis-security-policy-updates-to-version-6-1); AU parameters from the [FBI CJIS Security Policy Resource Center](https://www.fbi.gov/services/cjis/cjis-security-policy-resource-center) (the FBI PDF itself was not retrieved) |

## 3. Requirements by framework

"Planned design" describes what the draft schema and the planned product do; Phase 0 enforces little of it (see [limitations](../limitations.md)). **Gap** points to section 9.

### 3.1 PCI DSS v4.0.1 (Requirement 10)

Scope note: Faithful Directory is in PCI scope only if it manages accounts in, or connects to, the cardholder data environment (CDE). Most of Requirement 10 applies to every system in scope.

| ID | What it requires for audit logs | Planned design | Source |
|---|---|---|---|
| 10.2.1 | Audit logs are enabled and active on all in-scope components. | Ledger written on every action; fails closed. `audit.start`, `audit.stop`. | PCI DSS v4.0.1 ([PCI SSC Document Library](https://www.pcisecuritystandards.org/document_library/)) |
| 10.2.1.1 | Log every individual user access to cardholder data. | Directory objects that hold CHD are not stored by this product. Reads of regulated objects need a read action. **Gap 7.** | same |
| 10.2.1.2 | Log all actions taken with administrative access, including use of application or system accounts. | `actor.tier`, `actor.roles`, `actor.type=service`; every catalog action. Non-user object actions missing. **Gap 2.** | same |
| 10.2.1.3 | Log all access to the audit logs. | `audit.log.read`, `audit.export`. | same |
| 10.2.1.4 | Log invalid logical access attempts. | `auth.failure`; `status=denied` plus `authorization.decision=deny`. | same |
| 10.2.1.5 | Log changes to identification and authentication credentials, account creation, privilege elevation, and changes to administrator accounts. | `user.create`, `user.password.*`, `user.mfa.reset`, `elevation.grant`, `role.assign`, `group.member.add`. Self-service factor changes and API keys missing. **Gap 3.** | same |
| 10.2.1.6 | Log start, stop or pause of audit logs and creation of new audit logs. | `audit.start`, `audit.stop`. No pause or destination-change action. **Gap 4.** | same |
| 10.2.1.7 | Log creation and deletion of system-level objects. | `connector.change`, `node.start`. AD objects such as computers, OUs, GPOs and service accounts have no actions. **Gap 2.** | same |
| 10.2.2 | Each entry has user ID, event type, date and time, success or failure, origin, and the affected data, component, or resource. | `actor.uid`, `action`, `time`, `status`, `src_endpoint`, `targets`. Fully covered. | same |
| 10.3.1 | Limit read access to audit logs to people with a job-related need. | Role-limited read; read is logged. Needs a named audit-reader role. **Gap 9.** | same |
| 10.3.2 | Protect audit logs from modification by individuals. | Append-only ledger; no edit or delete inside retention. | same |
| 10.3.3 | Promptly back up logs to a central, secure or hard-to-alter location. | SIEM delivery and write-once archive. | same |
| 10.3.4 | Use file integrity monitoring or change detection on logs. | Hash chain (`seq`, `prev_hash`, `hash`) plus `audit.verify`. Add a tamper-detected event. **Gap 5.** | same |
| 10.4.1, 10.4.1.1 | Review key-system logs at least daily; use automated mechanisms. | SIEM forwarding supports this. The product does not record that a review happened. **Gap 1.** | same |
| 10.4.2, 10.4.2.1 | Review other components periodically, at a frequency set by a targeted risk analysis. | Same as the preceding row. | same |
| 10.4.3 | Follow up on exceptions and anomalies found in review. | `authorization.ticket` links to a ticket. Review record missing. **Gap 1.** | same |
| 10.5.1 | Keep 12 months of audit log history; keep the most recent 3 months immediately available. | 13 months online or nearline; 90 days online. See section 6. | same |
| 10.6.1-10.6.3 | Synchronize clocks, use designated time sources, and restrict and log changes to time settings. | `time_sync`, `time.sync.lost`. Time-setting changes need their own event. **Gap 4.** | same |
| 10.7.2, 10.7.3 | Detect, alert on and respond to failures of critical security controls, including log review mechanisms; record duration and cause. | `audit.delivery.backlog`, `time.sync.lost`. No ledger-write-failure or restore events with cause and duration. **Gap 5.** | same |

### 3.2 SOX (ITGCs, PCAOB AS 2201, COSO, record retention)

SOX has no list of log fields. Audit-log expectations come from the auditor's testing of IT general controls (ITGCs) over access, program change, and operations. COSO is the usual control framework. **[UNVERIFIED]** that COSO names logging specifically; COSO text was not retrieved (it is licensed).

| ID | What it requires for audit logs | Planned design | Source |
|---|---|---|---|
| AS 2201 .36, .47 | The auditor must understand how IT affects control flow. The reliability of automated controls depends on effective ITGCs. | Complete, tamper-evident records of access and change support auditor testing. | [PCAOB AS 2201](https://pcaobus.org/oversight/standards/auditing-standards/details/AS2201) |
| AS 2201 B28-B33 | Reliance on prior-year testing of automated controls requires effective controls over program changes, program access, and computer operations. | Change: `intent.*`, `flight.*`, `config.change`, `update.*` with `authorization.approvals`. Access: user, group, role, and elevation actions. Operations: `backup.run`, `node.*`. | same |
| ITGC: access provisioning and removal | Evidence of who requested, approved and performed each access change, and timely removal. | `access.request`, `access.decision`, `user.disable`, `group.member.remove`, `authorization.approvals`, `sod_checked`, `self_approval`. | Auditor practice; **[UNVERIFIED]** as a published requirement |
| ITGC: periodic access review | Evidence that reviews were done, by whom, over what population. | `review.decision` exists. Campaign start and completion are missing. **Gap 11.** | Auditor practice; **[UNVERIFIED]** |
| ITGC: change management | Authorization, testing, and approval evidence for changes. | `flight.stage`, `flight.promote`, `flight.rollback`, `authorization.ticket`, `changes[]` before and after. | Auditor practice; **[UNVERIFIED]** |
| SEC Reg. S-X Rule 2-06(a) | Accounting firms keep audit and review workpapers and related records for seven years after the audit or review concludes. It binds the auditor, not the audited company. | Customers may keep ITGC evidence logs 7 years to support the audit. Default archive is 7 years. | [SEC press release 2003-11](https://www.sec.gov/news/press/2003-11.htm) |
| PCAOB AS 1215 | Auditor documentation retention (seven years). | Same. | [AS 1215](https://pcaobus.org/Standards/Auditing/Pages/AS1215_Appendix_A.aspx) **[UNVERIFIED]** (page listed in search, not read) |
| SOX section 802 (18 USC 1519) | Criminal penalty for altering or destroying records to obstruct an investigation. | Immutability and `audit.retention.purge` logging. Add legal hold. **Gap 10.** | **[UNVERIFIED]** (statute not fetched) |

### 3.3 SOC 2 (Trust Services Criteria)

Criterion numbers are from the AICPA 2017 TSC. The criteria text could not be read (paywall), so the descriptions are the authors' understanding. All rows **[UNVERIFIED]** until checked against the licensed text.

| ID | What it requires for audit logs | Planned design | Source |
|---|---|---|---|
| CC6.1 | Logical access controls protect information assets. Logs show who accessed what. | `auth.*`, `authorization`, `actor.auth`. | [AICPA TSC](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022) **[UNVERIFIED]** |
| CC6.2, CC6.3 | Users are registered, authorized, changed, and removed with approval. | `user.*`, `access.*`, `role.*`, `authorization.approvals`. | same |
| CC6.8 | Controls prevent or detect unauthorized or malicious software. | `update.start`, `update.rollback`, `connector.change`, `flight.*`. | same |
| CC7.1 | Detect configuration changes and new vulnerabilities. | `directory.change.external`, `intent.drift.detected`, `config.change`. | same |
| CC7.2 | Monitor components for anomalies and evaluate them. | SIEM forwarding; `severity`; `audit.delivery.backlog`. Review evidence missing. **Gap 1.** | same |
| CC7.3 | Evaluate security events to decide if they are incidents. | Events carry `correlation` for investigation. No incident link. **Gap 12.** | same |
| CC7.4, CC7.5 | Respond to and recover from incidents. | `backup.run`, `restore.run`, `break_glass.use`. | same |
| CC8.1 | Changes are authorized, designed, tested, and approved. | `intent.*`, `flight.*`, `authorization.ticket`, `approvals`. | same |

SOC 2 sets no log retention period. Type II auditors need logs for the whole observation period (commonly 3 to 12 months). **[UNVERIFIED]** as a norm.

### 3.4 HIPAA Security Rule (45 CFR Part 164)

The January 2025 proposed rule would change much of the Security Rule. It is **not final**. HHS agenda dates now point to about July 2027. Whether the proposal changes audit-log or retention text was not verified; the coverage consulted does not say. Do not design to the proposal.

| ID | What it requires for audit logs | Planned design | Source |
|---|---|---|---|
| 164.312(b) | Use mechanisms that record and examine activity in systems that hold ePHI. | The ledger records activity. Faithful Directory does not hold ePHI, but it controls access to systems that do. | [eCFR 164.312](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C/section-164.312) |
| 164.308(a)(1)(ii)(D) | Regularly review records of system activity such as audit logs and access reports. | SIEM forwarding. Review record missing. **Gap 1.** | [eCFR 164.308](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C/section-164.308) **[UNVERIFIED]** (fetch failed; wording from memory) |
| 164.308(a)(5)(ii)(C) | Monitor log-in attempts and report discrepancies (addressable). | `auth.failure`, `auth.login`. | same **[UNVERIFIED]** |
| 164.312(a)(2)(i) | Unique user identification. | `actor.uid`. | [eCFR 164.312](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C/section-164.312) **[UNVERIFIED]** (not in the text consulted) |
| 164.312(c)(1), (c)(2) | Protect ePHI from improper alteration; mechanism to confirm it has not been altered (addressable). | Hash chain protects the logs themselves. | [eCFR 164.312](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C/section-164.312) |
| 164.312(d) | Verify that a person seeking access is who they claim. | `actor.auth`, `authorization.verification` for help desk. | same |
| 164.316(b)(1), (b)(2)(i) | Keep required policies, procedures and records of required actions in written or electronic form for 6 years from creation or last effective date, whichever is later. | 7-year archive covers 6 years. Whether raw audit logs count as "documentation" is not settled by the text; 6 years is treated as the safe minimum. | [eCFR 164.316](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C/section-164.316) |

### 3.5 GDPR

| ID | What it requires for audit logs | Planned design | Source |
|---|---|---|---|
| Art. 5(1)(c) | Keep personal data adequate, relevant and limited to what is necessary. | "Verbose about actions, sparing with personal data" principle; `privacy.personal_data[]`; per-destination `minimal` profile. | [GDPR Art. 5](https://gdpr-info.eu/art-5-gdpr/) |
| Art. 5(1)(e) | Keep identifiable data no longer than necessary. | Retention classes; pseudonymize archived events; purge logged. | same |
| Art. 5(1)(f), 5(2) | Appropriate security; controller must be able to show compliance. | Tamper-evident ledger; audit trail is itself evidence. | same |
| Art. 30(1) | Controllers keep records of processing (purposes, data categories, recipients, transfers, erasure time limits, security measures). | Faithful Directory's own processing record is separate from the audit log. The log's `privacy.purpose` and `retention_class` supply input. The product should ship a processing-record template. **Gap 13.** | [GDPR Art. 30](https://gdpr-info.eu/art-30-gdpr/) |
| Art. 32(1)-(2) | Technical and organizational security appropriate to risk, including pseudonymisation, ongoing integrity and confidentiality, and regular testing. | Hash chain, keyed-hash pseudonymization, `audit.verify`. | [GDPR Art. 32](https://gdpr-info.eu/art-32-gdpr/) |
| Art. 33(1), 33(3), 33(5) | Notify the authority within 72 hours where feasible; record every breach with facts, effects, and remedial action. | Logs provide the facts. No incident record object. **Gap 12.** | [GDPR Art. 33](https://gdpr-info.eu/art-33-gdpr/) |
| Art. 15, 17 | Access and erasure rights. Logs holding personal data is in scope unless an exception applies. | `privacy.data_subjects[]`, `privacy.request.*`. See section 8. | [EUR-Lex](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32016R0679) |
| Art. 6(1)(c), (f); Recital 49 | Lawful bases for security logging (legal obligation; legitimate interest, including network and information security). | `privacy.purpose`. | **[UNVERIFIED]** (EUR-Lex body text not retrievable; from background knowledge of the text) |

### 3.6 CCPA/CPRA and CPPA regulations

| ID | What it requires for audit logs | Planned design | Source |
|---|---|---|---|
| Civ. Code 1798.100(c) | Collection, use, retention and sharing must be reasonably necessary and proportionate to disclosed purposes. | Same minimization design as GDPR. | [CCPA statute](https://cppa.ca.gov/regulations/pdf/ccpa_statute_eff_20260101.pdf) (as cited in 11 CCR 7002) |
| 11 CCR 7101(a), (b) | Keep records of consumer requests and responses for at least 24 months. Each record notes request date, nature, how made, response date, nature of response, and basis for any denial. Keep records secure. | `privacy.request.*` events. The required fields are not all present. **Gap 8.** | [CPPA regulations text](https://www.cppa.ca.gov/regulations/pdf/cppa_regs.pdf) |
| 11 CCR 7101(d), (e) | Use these records only to review and improve compliance processes; share only as needed to meet a legal duty. No duty to keep personal information only to serve a request. | Purpose limitation: `privacy.purpose=legal_obligation`; access restricted. | same |
| 11 CCR 7120 | Cybersecurity audits apply to businesses posing "significant risk." Per a law-firm summary: 50 percent or more of revenue from selling or sharing personal information, or revenue over $25 million plus processing of 250,000 consumers/households or 50,000 consumers' sensitive personal information. | Applicability is the customer's call. | [Wilson Elser](https://www.wilsonelser.com/publications/californias-ccpa-new-cybersecurity-audit-rules-applicability-thresholds-audit-scope-and-compliance-timelines) (secondary) **[UNVERIFIED]** against the regulation text |
| 11 CCR 7121 | Audit certification due **2028-04-01** (revenue over $100M), **2029-04-01** ($50M to $100M), **2030-04-01** (under $50M). | None needed in product; evidence from logs. | [CPPA announcement](https://www.cppa.ca.gov/announcements/2025/20250923.html) |
| 11 CCR 7123 | The audit scope lists 18 components, including "audit log management" (examples: centralized storage, retention, monitoring), account management and access controls, and technologies to monitor authorized users' activity. | Central ledger, SIEM forwarding, `audit.log.read`. | [Wilson Elser](https://www.wilsonelser.com/publications/californias-ccpa-new-cybersecurity-audit-rules-applicability-thresholds-audit-scope-and-compliance-timelines) (secondary) and [CPPA modification text](https://www.cppa.ca.gov/regulations/pdf/ccpa_updates_cyber_risk_admt_fsor_and_uid.pdf) for 7123(c)(3)(A), (c)(8)(A). The audit-log component wording is **[UNVERIFIED]** from a primary source. |
| 11 CCR 7122(g) | Business and auditor keep all documents relevant to each audit for five years. | 7-year archive covers it. | Wilson Elser (secondary). The primary text consulted has the section but not the period. **[UNVERIFIED]** |
| 11 CCR 7155(c) | Risk assessment record retention requirement exists. | Period not retrieved. | [CPPA modification text](https://www.cppa.ca.gov/regulations/pdf/ccpa_updates_cyber_risk_admt_fsor_and_uid.pdf). **[UNVERIFIED]** period |
| Civ. Code 1798.81.5 | Reasonable security for personal information. | Whole design. | **[UNVERIFIED]** (not fetched) |

The CPPA regulations were effective 2026-01-01. Risk assessment compliance began then, with an attestation and summary due by 2028-04-01 ([CPPA announcement](https://www.cppa.ca.gov/announcements/2025/20250923.html)).

### 3.7 NIST SP 800-53 Rev 5 AU family and NIST SP 800-171 Rev 3 / CMMC Level 2

Control names come from the NIST catalog. The SP 800-171 Rev 3 text was confirmed; the 800-53 text is from background knowledge of the public catalog and is marked **[UNVERIFIED]** in this session. Release 5.2.0 targets software development and deployment; no AU change was found in it, but that could not be confirmed. **[UNVERIFIED]**

| ID | What it requires for audit logs | Planned design | Source |
|---|---|---|---|
| AU-2 | Define the event types to be logged and review the list. | Section 4 action catalog; test enforces mapping. Add an annual-review note. | [NIST CSRC](https://csrc.nist.gov/projects/risk-management/sp800-53-controls/release-search) **[UNVERIFIED]** |
| AU-3 | Records contain event type, time, location, source, outcome, and identities. | Envelope covers all. | same |
| AU-3(1) | Additional information (for example duration, source and destination addresses, object name, bytes). | No `dst_endpoint`, no session duration. **Gap 6.** | same |
| AU-4, AU-5 | Allocate storage; alert on logging failure. | `audit.delivery.backlog`. No capacity or write-failure events. **Gap 5.** | same |
| AU-6, AU-6(1), AU-6(3) | Review and report; automate; correlate across repositories. | `correlation` fields; SIEM. Review record missing. **Gap 1.** | same |
| AU-8 | Accurate timestamps from authoritative time. | `time`, `time_sync`. | same |
| AU-9 | Protect audit information and tools. | Append-only, role-limited, hash chain. | same |
| AU-9(2) | Store on a physically separate system or component. | Write-once archive and SIEM copies. Document that the archive is a separate system. **Gap 9.** | same |
| AU-9(3) | Cryptographic protection of audit information. | Hash chain, HMAC fingerprints, `integrity.key_id`. Sign checkpoints. **Gap 9.** | same |
| AU-9(4) | Limit management of audit logging to a subset of privileged users. | Needs distinct `audit-admin` role. **Gap 9.** | same |
| AU-10 | Non-repudiation: irrefutable evidence an individual took an action. | `actor`, `session_uid`, `approvals`. Hash chain alone is not a signature. **Gap 9.** | same |
| AU-11 | Retain audit records for an organization-defined period. | Retention classes. See section 6. | same |
| AU-12 | Generate records for defined events at defined components with AU-3 content. | `internal/audit` rejects incomplete events. | same |
| 800-171r3 03.03.01 | Specify event types to log; review and update periodically. | Catalog. | [NIST SP 800-171r3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-171r3.pdf) |
| 03.03.02 | Records capture event type, time, location, source, outcome, identities. | Envelope. | same |
| 03.03.03 | Generate records and retain per the records retention policy. | Retention classes. | same |
| 03.03.04 | Alert designated personnel within a defined time when logging fails. | Add failure event and alert. **Gap 5.** | same |
| 03.03.05 | Review records periodically; report; correlate across repositories. | **Gap 1.** | same |
| 03.03.06 | Provide reduction and report generation that preserves original content and time order. | Indexed search and `audit.export`. Report generation is a product feature to confirm. | same |
| 03.03.07 | Use internal system clocks; UTC or fixed offset; defined granularity. | `time` is UTC with nanoseconds. | same |
| 03.03.08 | Protect audit information and tools; limit management of logging to a subset of privileged users. | Same as AU-9 and AU-9(4). **Gap 9.** | same |
| CMMC Level 2 | 110 practices drawn from SP 800-171 (Rev 2, 3.3.1 to 3.3.9). Contract phases start 2025-11-10. | Same coverage as the preceding row. | [KPMG](https://kpmg.com/us/en/articles/2025/cybersecurity-dod-final-rule-on-cmmc-contract-requirements-reg-alert.html); Rev 2 numbering **[UNVERIFIED]** |

### 3.8 ISO/IEC 27001:2022 Annex A (and 27002:2022 guidance)

| ID | What it requires for audit logs | Planned design | Source |
|---|---|---|---|
| A.8.15 Logging | Produce, store, protect, and analyze logs. Guidance: user ID, activity, date and time, device or system and location, network address and protocol; log access attempts, data access, configuration changes, privileged use, identity administration, and enabling or disabling security tools. Protect logs so no user can alter or delete their own, using techniques such as append-only storage and hashing. De-identify when sharing with vendors. | Envelope plus catalog. System location missing. **Gap 10.** | [ISMS.online](https://www.isms.online/iso-27001/annex-a-2022/8-15-logging-2022/) (secondary summary) |
| A.8.16 Monitoring activities | Monitor networks, systems and applications for anomalous behavior and act on it. | SIEM forwarding; alerting. Review and alert events missing. **Gap 1.** | same; control text not read **[UNVERIFIED]** |
| A.8.17 Clock synchronization | Synchronize clocks to approved time sources. | `time_sync`, `time.sync.lost`. | same **[UNVERIFIED]** |
| A.5.28 Collection of evidence | Identify, collect and preserve evidence of information security events. | Hash chain, `audit.export`, legal hold. **Gap 10.** | **[UNVERIFIED]** (not fetched) |
| A.5.34 (privacy) | Handle personal data in logs under privacy rules. | Section 8. | ISMS.online reference to 5.34 |

ISO sets no log retention period. ISO guidance says logging every event may be impractical; the catalog is the scoping decision.

### 3.9 NYDFS 23 NYCRR Part 500

| ID | What it requires for audit logs | Planned design | Source |
|---|---|---|---|
| 500.6(a) | Securely maintain systems that, to the extent applicable and based on the risk assessment, (1) can reconstruct material financial transactions and (2) include audit trails to detect and respond to cybersecurity events with a reasonable likelihood of materially harming normal operations. | Full action ledger with correlation; Faithful Directory supplies the identity-and-access part of the audit trail. | [Cornell LII 500.6](https://www.law.cornell.edu/regulations/new-york/23-NYCRR-500.6) |
| 500.6(b) | Keep the records required by this section for not fewer than five years. | 7-year archive covers it. | same. The 2017 text had separate 5-year and 3-year periods. The version consulted applies five years to all records. Confirm against the official DFS text. **[UNVERIFIED]** from the primary DFS publication |

### 3.10 FBI CJIS Security Policy v6.1 (AU family)

Parameters below are taken from a state agency copy of the v6.1 requirements companion. They apply only if the customer handles criminal justice information.

| ID | What it requires for audit logs | Planned design | Source |
|---|---|---|---|
| AU-2 | Log successful and unsuccessful log-ons; permission attempts (access, create, write, delete, change); password changes; privileged-account actions; and access to, modification of, or destruction of audit logs. Review event types annually. | `auth.*`, `status=denied`, `user.password.*`, tier and roles, `audit.log.read`, `audit.retention.purge`. | [FBI CJIS Security Policy v6.1](https://www.fbi.gov/services/cjis/cjis-security-policy-resource-center) **[UNVERIFIED]** (not checked against the FBI text) |
| AU-3 | Type, time, location, source, outcome, and identities. (The III transaction fields are for the agency's own CJI systems.) | Envelope. | same |
| AU-3(1) | Also session or transaction duration, source and destination addresses, object name, bytes. | **Gap 6.** | same |
| AU-3(3) | Limit personal information in audit records to the minimum necessary. | Privacy design. See section 8. | same |
| AU-5 | Alert personnel within **1 hour** of a logging failure, restart logging, verify. | **Gap 5.** | same |
| AU-6, AU-6(1), AU-6(3) | Review **weekly**; automate; correlate. | **Gap 1.** | same |
| AU-8 | Internal system clocks; hundredths of a second; UTC or fixed offset. | `time` UTC, nanosecond precision. | same |
| AU-9, AU-9(4) | Protect audit information and alert on unauthorized access, change or deletion; limit management to audit, security, and system admins. | Hash chain; **Gap 5, Gap 9.** | same |
| AU-11 | Keep **at least 1 year**, longer if needed for legal, audit, or operational purposes. | 13 months online covers it. | same |
| AU-12 | Generate records for defined event types, with AU-3 content. | `internal/audit` validation. | same |

## 4. Union minimum event content

Each field is required by at least one framework. "Draft field" is the name in `audit-events.md`.

| Field needed | Required by | Draft field | Status |
|---|---|---|---|
| Unique user identity | PCI 10.2.2; HIPAA 164.312(a)(2)(i) (unverified); NIST AU-3; 800-171 03.03.02; ISO 8.15; CJIS AU-3; SOC 2 CC6.1; NYDFS 500.6 | `actor.uid`, `name`, `upn`, `sid` | Covered |
| Event type | PCI 10.2.2; NIST AU-3; ISO 8.15; CJIS AU-3 | `action`, `class_uid`, `activity_id` | Covered |
| Date and time | PCI 10.2.2; NIST AU-3, AU-8; 800-171 03.03.07; ISO 8.15, 8.17; CJIS AU-8 | `time`, `observed_time`, `time_sync` | Covered. CJIS needs hundredths of a second; this design exceeds it. |
| Success or failure | PCI 10.2.2; NIST AU-3; CJIS AU-3 | `status`, `status_code`, `status_detail` | Covered |
| Origin of event | PCI 10.2.2; NIST AU-3 ("source"); ISO 8.15 | `src_endpoint` (`ip`, `hostname`, `device_id`) | Covered |
| Affected data, component, or resource | PCI 10.2.2; NIST AU-3 ("identities" of objects); CJIS AU-3 | `targets[]` | Covered |
| Location (system) | NIST AU-3; 800-171 03.03.02; CJIS AU-3; ISO 8.15 | `observer.node_id`, `deployment_id` | **LACKS** site or region (`observer.location`). Gap 10. |
| Destination address | NIST AU-3(1); CJIS AU-3(1) | none | **LACKS** `dst_endpoint` (directory host or tenant URL called). Gap 6. |
| Session or transaction duration | NIST AU-3(1); CJIS AU-3(1) | none | **LACKS** `duration_ms`. Gap 6. |
| Object or filename | NIST AU-3(1); CJIS AU-3(1) | `targets[].name`, `dn` | Covered |
| Bytes sent or received | NIST AU-3(1); CJIS AU-3(1) | none | **LACKS** (low priority; apply to bulk export). Gap 6. |
| Privileged or administrative marker | PCI 10.2.1.2; CJIS AU-2 | `actor.tier`, `roles[]`, `authorization.break_glass` | Covered |
| Authentication method and strength | ISO 8.15; CJIS (MFA); HIPAA 164.312(d) | `actor.auth` | Covered |
| Session identifier | NIST AU-3 (traceability); ISO 8.15 | `actor.session_uid` | Covered |
| Device identity | ISO 8.15 | `src_endpoint.device_id` | Covered |
| Before and after values of a change | ISO 8.15 (config changes); SOX and SOC 2 CC8.1 evidence | `changes[]` | Covered |
| Approver and authorization basis | SOX ITGC; SOC 2 CC6.2, CC8.1 | `authorization.approvals[]`, `policy_ids[]`, `sod_checked` | Covered |
| Ticket or business reason | SOX and SOC 2 change evidence | `authorization.ticket` | Partial. **LACKS** free-text `justification`. Gap 10. |
| Reviewer identity, review date, scope, findings | PCI 10.4.1-10.4.3; HIPAA 164.308(a)(1)(ii)(D); NIST AU-6; CJIS AU-6 | none | **LACKS** review record. Gap 1. |
| Duration and cause of control failure | PCI 10.7.3 | none | **LACKS** `failure` object. Gap 5. |
| Consumer request record: date, nature, channel, response date, response type, denial basis | CCPA 11 CCR 7101(b) | `privacy.request.*` actions only | **LACKS** fields. Gap 8. |
| Data subject identifiers | GDPR Art. 15, 17; CCPA | `privacy.data_subjects[]` | Covered |
| Personal-data field list | GDPR Art. 5(1)(c); CJIS AU-3(3) | `privacy.personal_data[]` | Covered |
| Purpose of processing | GDPR Art. 5(1)(b) and 30; CCPA 1798.100(c) | `privacy.purpose` | Covered |
| Retention class and hold state | NIST AU-11; GDPR 5(1)(e); legal hold | `privacy.retention_class` | Partial. **LACKS** hold flag. Gap 10. |
| Integrity proof | PCI 10.3.4; NIST AU-9, AU-9(3); ISO 8.15 | `integrity.*` | Covered. Signature not defined. Gap 9. |
| Time sync state | PCI 10.6; ISO 8.17 | `time_sync` | Covered |
| Correlation to ticket or incident | SOC 2 CC7.3; GDPR Art. 33(5) | `correlation.*` | Partial. **LACKS** incident link. Gap 12. |

## 5. Events that must be logged

"Catalog" is section 4 of `audit-events.md`.

| Event required | Required by | Catalog action | Status |
|---|---|---|---|
| Successful and failed log-on | PCI 10.2.1.4; HIPAA 164.308(a)(5)(ii)(C); CJIS AU-2; ISO 8.15 | `auth.login`, `auth.failure` | Covered |
| Log-off and session end | ISO 8.15; NIST AU-2 | `auth.logout`, `session.revoke` | Covered |
| Invalid or denied access attempts | PCI 10.2.1.4; CJIS AU-2 | any action with `status=denied` | Covered |
| Account create, change, delete | PCI 10.2.1.5; SOC 2 CC6.2; SOX | `user.*` | Covered for users |
| Group and membership changes | PCI 10.2.1.5; SOX | `group.create`, `group.delete`, `group.member.*` | Covered. No `group.update`. Gap 2. |
| Create, change, delete of computers, OUs, GPOs, service accounts, gMSAs, cert templates, settings | PCI 10.2.1.7, 10.2.1.2; ISO 8.15 | none | **LACKS** Gap 2 |
| Privilege elevation, role changes | PCI 10.2.1.5; CJIS AU-2 | `elevation.*`, `role.assign`, `role.revoke` | Covered |
| Credential changes (password, MFA, tokens) | PCI 10.2.1.5; CJIS AU-2 | `user.password.reset`, `user.password.set`, `user.mfa.reset`, `user.tap.issue` | Partial. **LACKS** self-service password change, MFA enroll and remove, and API key create and revoke. Gap 3. |
| Access to audit logs | PCI 10.2.1.3; CJIS AU-2 | `audit.log.read`, `audit.export` | Covered |
| Audit log start, stop, pause, new log | PCI 10.2.1.6 | `audit.start`, `audit.stop` | Partial. **LACKS** pause and destination or profile change. Gap 4. |
| Modification or destruction of audit logs | CJIS AU-2, AU-9; PCI 10.3.4 | `audit.retention.purge` | Partial. **LACKS** tamper detected and verify result. Gap 5. |
| Failure of the logging process | NIST AU-5; 800-171 03.03.04; CJIS AU-5; PCI 10.7.2 | `audit.delivery.backlog` | Partial. **LACKS** ledger write failure, capacity warning, restored. Gap 5. |
| Failure of other critical security controls | PCI 10.7.2, 10.7.3 | `time.sync.lost` | Partial. **LACKS** connector health failure. Gap 5. |
| Time source change or loss | PCI 10.6.3; ISO 8.17 | `time.sync.lost` | Partial. **LACKS** `time.config.change`, `time.sync.restored`. Gap 4. |
| Configuration and platform change | ISO 8.15; SOC 2 CC8.1; SOX | `config.change`, `connector.change`, `update.*`, `cert.renew` | Covered |
| Change approval, test, promotion | SOC 2 CC8.1; SOX ITGC | `intent.*`, `flight.*`, `workflow.change` | Covered |
| Access request, approval, removal | SOC 2 CC6.2, CC6.3; SOX | `access.*`, `group.member.remove`, `user.disable` | Covered |
| Access review campaign and decisions | SOX ITGC; SOC 2 CC6.3 | `review.decision` | Partial. **LACKS** campaign start and completion. Gap 11. |
| Reads of secrets | NIST AU-2; ISO 8.15 | `secret.*` | Covered |
| Reads of regulated or privileged objects, bulk search, or export | PCI 10.2.1.1; HIPAA 164.312(b); CJIS AU-2 | `audit.export` only for audit data | **LACKS** `object.read` and `directory.export`. Gap 7. |
| Log review performed | PCI 10.4; HIPAA 164.308(a)(1)(ii)(D); NIST AU-6; CJIS AU-6 | none | **LACKS** `audit.review.record`. Gap 1. |
| Alert raised from detection rules | PCI 10.4.1.1; SOC 2 CC7.2 | none | **LACKS** `audit.alert.raise`. Gap 1. |
| Consumer or data-subject requests | GDPR Art. 15, 17; CCPA 7101 | `privacy.request.*` | Covered (fields under Gap 8) |
| Security incident or breach record | GDPR Art. 33(5); NYDFS 500.17 (not covered by this file); SOC 2 CC7.3 | none | **LACKS** Gap 12 (optional link, not a full incident system) |
| Legal hold set or released | SOX 802; GDPR Art. 17(3)(e); CCPA legal-claims exemption | none | **LACKS** `audit.legal_hold.set` and `.release`. Gap 10. |
| Audit key rotation or destruction | NIST AU-9(3); GDPR Art. 32 | `cert.renew` (certificates only) | **LACKS** `audit.key.rotate`. Gap 9. |
| Backup and restore | SOC 2 CC7.5; SOX operations | `backup.run`, `restore.run` | Covered |
| Break-glass use | SOX; HIPAA; SOC 2 | `break_glass.use` | Covered |

## 6. Retention

| Framework | Requirement | Source |
|---|---|---|
| PCI DSS 10.5.1 | 12 months of history; most recent 3 months immediately available | PCI DSS v4.0.1 ([PCI SSC Document Library](https://www.pcisecuritystandards.org/document_library/)) |
| SOX | No log retention period for the company. Auditor retains workpapers 7 years (Rule 2-06). Many companies keep ITGC evidence 7 years. Policy-driven. | [SEC](https://www.sec.gov/news/press/2003-11.htm) |
| SOC 2 | Not specified; policy-driven. Must cover the audit period. **[UNVERIFIED]** | AICPA TSC |
| HIPAA | 6 years for required documentation (164.316(b)(2)(i)). Raw logs not named; use 6 years as the safe floor. | [eCFR 164.316](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C/section-164.316) |
| GDPR | No fixed period. Storage limitation (Art. 5(1)(e)) requires a justified period. | [GDPR Art. 5](https://gdpr-info.eu/art-5-gdpr/) |
| CCPA/CPPA | 24 months for consumer request records (7101(a)); 5 years for cybersecurity audit documents (7122(g), secondary source). Log retention itself is not specified. | [CPPA regulations](https://www.cppa.ca.gov/regulations/pdf/cppa_regs.pdf); Wilson Elser **[UNVERIFIED]** for 5 years |
| NIST 800-53 AU-11, 800-171 03.03.03 | Organization-defined; per records retention policy. | [NIST SP 800-171r3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-171r3.pdf) |
| CMMC Level 2 | Not specified beyond the NIST practice; policy-driven. | KPMG |
| ISO 27001 8.15 | Not specified; policy-driven. | ISMS.online |
| NYDFS 500.6(b) | 5 years (see 3.9 for caveat). | [Cornell LII](https://www.law.cornell.edu/regulations/new-york/23-NYCRR-500.6) |
| CJIS AU-11 | At least 1 year. | [FBI CJIS Security Policy v6.1](https://www.fbi.gov/services/cjis/cjis-security-policy-resource-center) **[UNVERIFIED]** (not checked against the FBI text) |

### 6.1 Default profile: confirmed with one correction

The draft default is 90 days online, 13 months online or nearline, and 7 years in a write-once archive.

- **13 months** meets PCI (12 months plus margin) and CJIS (1 year).
- **7 years** meets HIPAA (6), NYDFS (5), CPPA audit documents (5), and the common SOX practice (7). It is the longest common requirement. It is a conservative default, not a legal mandate for most frameworks.
- **Correction: use 3 calendar months, not 90 days, for "immediately available."** PCI says "three months." 90 days is about 2.96 months and some assessors will read it strictly. Set the online window to **93 days** (or "3 calendar months").
- **Add CCPA request records:** keep `privacy.request.*` events at least 24 months. They are covered by the archive, but the online window may need to be longer for them.
- **Tension:** 7 years of identifiable personal data conflicts with GDPR storage limitation unless justified. The draft already pseudonymizes archived events after a configurable period. Keep that, and make the default period 13 months for the pseudonymization step. Customers in only one framework should be able to select a shorter profile. See sections 6.1 and 9 (item 14).

## 7. Protection, integrity, time, and review

| Framework | Protection and integrity | Time synchronization | Log review | Design |
|---|---|---|---|---|
| PCI DSS | 10.3.1-10.3.4: restrict read, prevent modification, back up centrally, change detection | 10.6.1-10.6.3 | 10.4.1 daily for key systems; 10.4.2 risk-based for others | Append-only hash chain, SIEM and archive copies, `time_sync`. Review record missing (Gap 1). |
| SOX | ITGC reliance needs effective controls over access, change, operations (AS 2201 B28-B33) | Not specified | Not specified | Same. Evidence retained 7 years. |
| SOC 2 | CC6.1 and CC7.x (wording unverified) | Not specified | CC7.2 monitor and evaluate | Same. |
| HIPAA | 164.312(c)(1)-(2) integrity | Not specified | 164.308(a)(1)(ii)(D) regular review | Review record missing (Gap 1). |
| GDPR | Art. 32: pseudonymisation, integrity, testing | Not specified | Not specified | Keyed-hash pseudonymization; `audit.verify`. |
| CCPA/CPPA | 7101(a) reasonable security for request records; 7123 audit-log management component | Not specified | 7123(c)(8)(A) monitoring of authorized users (primary text) | Same. |
| NIST 800-53 | AU-9, AU-9(2), AU-9(3), AU-9(4), AU-10 | AU-8 | AU-6, AU-6(1), AU-6(3) | Signature and role separation missing (Gap 9). |
| 800-171r3 / CMMC | 03.03.08 | 03.03.07 | 03.03.05 | Same. |
| ISO 27001 | 8.15: no one can alter or delete own logs; append-only, hashing | 8.17 | 8.16 monitoring | Same. |
| NYDFS | 500.6(a) secure systems | Not specified | Not specified | Same. |
| CJIS v6.1 | AU-9 alert on unauthorized access, change, deletion; AU-9(4) limited admins | AU-8 hundredths of a second, UTC, or fixed offset | AU-6 weekly | Tamper alert needed (Gap 5). |

Design strengths already in the draft: fail-closed writes, hash chain with checkpoints, role-limited and logged reads, `time_sync` on every event, UTC nanosecond timestamps.

## 8. Privacy constraints

Verbose logs hold personal data (names, UPNs, IP addresses, device IDs). Privacy law requires minimization and limited storage. Security and legal-duty logging is still allowed. The design resolves the tension as follows.

| Constraint | Source | Planned design |
|---|---|---|
| Collect only what is necessary (GDPR) | [GDPR Art. 5(1)(c)](https://gdpr-info.eu/art-5-gdpr/) | Record action detail, not personal content. Secrets never logged. `privacy.personal_data[]` lists the personal fields in each event. |
| Keep identifiable data only as long as necessary | [GDPR Art. 5(1)(e)](https://gdpr-info.eu/art-5-gdpr/) | Retention classes. Pseudonymize archived events after a set period; the ledger hashes a canonical form so the chain still verifies. Purges are logged. |
| Pseudonymization is a recognized safeguard | [GDPR Art. 32(1)](https://gdpr-info.eu/art-32-gdpr/) | Per-destination `pseudonymized` flag. Pseudonymized data may still count as personal data (EDPB view). **[UNVERIFIED]** |
| Reasonably necessary and proportionate collection and retention (CCPA) | [Civ. Code 1798.100(c)](https://cppa.ca.gov/regulations/pdf/ccpa_statute_eff_20260101.pdf) | `privacy.purpose` limits use; per-destination `minimal` profile. |
| Limit personal information in audit records to the minimum | CJIS AU-3(3), [FBI CJIS Security Policy v6.1](https://www.fbi.gov/services/cjis/cjis-security-policy-resource-center) **[UNVERIFIED]** (not checked against the FBI text) | Same design. |
| De-identify logs shared with vendors | ISO 8.15 guidance, [ISMS.online](https://www.isms.online/iso-27001/annex-a-2022/8-15-logging-2022/) | Destination profile `minimal` with pseudonymization on. |
| Limit use of consumer request records | [11 CCR 7101(d)](https://www.cppa.ca.gov/regulations/pdf/cppa_regs.pdf) | `privacy.purpose=legal_obligation`; role-limited access. |
| Access and erasure requests reach logs | GDPR Art. 15, 17; CCPA deletion | `privacy.data_subjects[]` is a data-subject index so requests can be answered by UID without full scans. Security logs may be retained under the exemptions below. Requests themselves are logged (`privacy.request.*`). |
| Exemptions that allow keeping security and legal-duty logs | GDPR Art. 17(3)(b), (e) (legal obligation; legal claims); Art. 6(1)(c), (f) and Recital 49 (security as legitimate interest); CCPA Civ. Code 1798.105(d) (security and integrity; legal obligation; legal claims) and 1798.145(a) | **[UNVERIFIED]** in this session: these passages were not retrievable. Counsel should confirm. Design records `privacy.purpose` so a customer can show which exemption it relies on. |
| Processing record | [GDPR Art. 30](https://gdpr-info.eu/art-30-gdpr/) | Ship a template (Gap 13). |

Rules recommended to customers (not legal advice): decide the lawful basis and retention per class; document it; pseudonymize outbound copies by default for third-party analytics; keep full-fidelity copies only in the customer's SIEM and archive.

## 9. Gaps and recommended schema changes

Numbered for the main session. "Gap N" references earlier in this document point here.

1. **Log review and alert evidence.** Add actions `audit.review.record` (reviewer, scope, period, result, exceptions, ticket) and `audit.alert.raise` (rule ID, severity, linked event IDs). Needed for PCI 10.4.1-10.4.3, HIPAA 164.308(a)(1)(ii)(D), NIST AU-6, 800-171 03.03.05, CJIS AU-6 (weekly), SOC 2 CC7.2, ISO 8.16.
2. **Object lifecycle for non-user, non-group targets.** Add `object.create`, `object.update`, `object.delete`, `object.move` (target types: `computer`, `ou`, `gpo`, `service_account`, `gmsa`, `cert_template`, `setting`), plus `group.update`. PCI 10.2.1.2 and 10.2.1.7; ISO 8.15.
3. **Credential and authentication-factor events.** Add `user.password.change` (self-service), `user.mfa.enroll`, `user.mfa.remove`, `apikey.create`, `apikey.revoke`, `apikey.rotate`, `service_account.secret.rotate`. PCI 10.2.1.5; CJIS AU-2 (password changes).
4. **Audit-system configuration and time events.** Add `audit.pause`, `audit.destination.change`, `audit.profile.change`, `time.config.change`, `time.sync.restored`. PCI 10.2.1.6, 10.6.3; ISO 8.17.
5. **Logging-failure and integrity events, with an alert target.** Add `audit.ledger.write_failure`, `audit.capacity.warning`, `audit.tamper.detected`, `audit.verify.result`, `connector.health.failed`, and a `failure` object `{ started_at, restored_at, cause }`. State an alert deadline of 1 hour for logging failures (CJIS AU-5 value; use as default). PCI 10.3.4, 10.7.2, 10.7.3; NIST AU-5, AU-9; 800-171 03.03.04.
6. **Additional audit information fields.** Add `dst_endpoint` (`hostname`, `ip`, `tenant`, `service`), `duration_ms`, and optional `bytes_in` and `bytes_out` for bulk operations. NIST AU-3(1); CJIS AU-3(1).
7. **Reads of regulated or privileged data.** Add `object.read` (privileged or `regulated` classification only, to limit volume) and `directory.export`. PCI 10.2.1.1; HIPAA 164.312(b); CJIS AU-2.
8. **Consumer request record fields.** Add a `privacy_request` object `{ type, received_at, channel, responded_at, response_type, denial_basis }` on `privacy.request.*`. Keep these events at least 24 months. CCPA 11 CCR 7101(b).
9. **Integrity and role separation.** Define signed checkpoints (asymmetric signature, key held apart from the ledger writer) for non-repudiation and cryptographic protection; add `audit.key.rotate`; define an `audit-admin` role distinct from system administrator and an `audit-reader` role; state that the archive is a physically separate system. NIST AU-9(2), AU-9(3), AU-9(4), AU-10; PCI 10.3.1; 800-171 03.03.08; CJIS AU-9(4).
10. **Retention, hold, and context.** Add `privacy.legal_hold` (bool, plus `hold_id`), actions `audit.legal_hold.set` and `.release`, `authorization.justification` (free text, no secrets), and `observer.location`. Change the online window from 90 days to 93 days (PCI "3 months"). SOX 802; GDPR Art. 17(3)(e); NIST AU-3; ISO 8.15; PCI 10.5.1.
11. **Access review campaigns.** Add `review.campaign.start` and `review.campaign.complete` (population size, reviewers, completion). SOX ITGC; SOC 2 CC6.3.
12. **Incident link.** Add optional `correlation.incident_id` and an action `incident.link` so events can be tied to a customer's incident record. GDPR Art. 33(5); SOC 2 CC7.3. Do not build an incident system.
13. **Processing record and mapping.** Ship a GDPR Art. 30 record template covering the audit pipeline, and a destination-profile guide per framework. Also fix `compliance` IDs to the list in section 10, and update the section 4 test so every action has at least one control ID.
14. **Add a regional retention profile selector.** Provide named profiles (for example `pci`, `hipaa`, `nydfs`, `cjis`, `gdpr-minimal`, `max`) so a customer subject to only some frameworks can choose a shorter period without hand-tuning. Default stays `max` (13 months online, 7 years archive).

## 10. Control IDs for the `compliance` field

Format: `FRAMEWORK-VERSION:ID`. Descriptions are written in the project's own wording.

```text
PCI-DSS-4.0.1:10.2.1          Audit logs enabled and active on all components
PCI-DSS-4.0.1:10.2.1.1        Log individual user access to cardholder data
PCI-DSS-4.0.1:10.2.1.2        Log all actions by administrative access
PCI-DSS-4.0.1:10.2.1.3        Log access to audit logs
PCI-DSS-4.0.1:10.2.1.4        Log invalid logical access attempts
PCI-DSS-4.0.1:10.2.1.5        Log credential changes, account creation, privilege elevation
PCI-DSS-4.0.1:10.2.1.6        Log start, stop, pause of audit logs
PCI-DSS-4.0.1:10.2.1.7        Log creation and deletion of system-level objects
PCI-DSS-4.0.1:10.2.2          Required content of each log entry
PCI-DSS-4.0.1:10.3.1          Restrict read access to audit logs
PCI-DSS-4.0.1:10.3.2          Protect audit logs from modification
PCI-DSS-4.0.1:10.3.3          Back up logs to secure central location
PCI-DSS-4.0.1:10.3.4          Change detection on audit logs
PCI-DSS-4.0.1:10.4.1          Review key-system logs at least daily
PCI-DSS-4.0.1:10.4.1.1        Automated log review mechanisms
PCI-DSS-4.0.1:10.4.2          Periodic review of other components
PCI-DSS-4.0.1:10.4.3          Address exceptions and anomalies
PCI-DSS-4.0.1:10.5.1          Retain 12 months, 3 months immediately available
PCI-DSS-4.0.1:10.6.1          Synchronize system clocks
PCI-DSS-4.0.1:10.6.2          Use designated time sources
PCI-DSS-4.0.1:10.6.3          Restrict and log time-setting changes
PCI-DSS-4.0.1:10.7.2          Detect and alert on failure of critical security controls
PCI-DSS-4.0.1:10.7.3          Respond to failures of critical security controls
SOX-PCAOB-AS2201:B28          ITGC reliance: program change, access, operations controls
SOX-PCAOB-AS2201:47           Reliability of automated controls depends on ITGCs
SOX-SEC-S-X:2-06              Auditor workpaper retention, 7 years
SOX-SEC-802:18USC1519         No alteration or destruction of records to obstruct
SOC2-TSC-2017r2022:CC6.1      Logical access security
SOC2-TSC-2017r2022:CC6.2      User registration and authorization
SOC2-TSC-2017r2022:CC6.3      Access changes and removal
SOC2-TSC-2017r2022:CC6.8      Detect or prevent unauthorized software
SOC2-TSC-2017r2022:CC7.1      Detect configuration changes
SOC2-TSC-2017r2022:CC7.2      Monitor for anomalies
SOC2-TSC-2017r2022:CC7.3      Evaluate security events
SOC2-TSC-2017r2022:CC7.4      Incident response
SOC2-TSC-2017r2022:CC8.1      Change management
HIPAA-SR:164.308(a)(1)(ii)(D) Review of information system activity
HIPAA-SR:164.308(a)(5)(ii)(C) Log-in monitoring
HIPAA-SR:164.312(a)(2)(i)     Unique user identification
HIPAA-SR:164.312(b)           Audit controls
HIPAA-SR:164.312(c)(1)        Integrity of ePHI
HIPAA-SR:164.312(d)           Person or entity authentication
HIPAA-SR:164.316(b)(2)(i)     6-year documentation retention
GDPR-2016-679:Art.5(1)(c)     Data minimisation
GDPR-2016-679:Art.5(1)(e)     Storage limitation
GDPR-2016-679:Art.5(1)(f)     Integrity and confidentiality
GDPR-2016-679:Art.30          Records of processing
GDPR-2016-679:Art.32          Security of processing
GDPR-2016-679:Art.33          Breach notification and breach records
CCPA-2026:1798.100(c)         Necessary and proportionate collection and retention
CCPA-2026:1798.105(d)         Deletion exceptions (security, legal obligation, legal claims)
CPPA-REGS-2026:7101           Keep consumer request records 24 months
CPPA-REGS-2026:7122(g)        Keep cybersecurity audit documents 5 years
CPPA-REGS-2026:7123           Cybersecurity audit scope including audit log management
NIST-800-53r5:AU-2            Event logging
NIST-800-53r5:AU-3            Content of audit records
NIST-800-53r5:AU-3(1)         Additional audit information
NIST-800-53r5:AU-4            Audit log storage capacity
NIST-800-53r5:AU-5            Response to logging failures
NIST-800-53r5:AU-6            Audit record review, analysis, reporting
NIST-800-53r5:AU-8            Time stamps
NIST-800-53r5:AU-9            Protection of audit information
NIST-800-53r5:AU-9(2)         Store on separate system
NIST-800-53r5:AU-9(3)         Cryptographic protection
NIST-800-53r5:AU-9(4)         Limit management to privileged subset
NIST-800-53r5:AU-10           Non-repudiation
NIST-800-53r5:AU-11           Audit record retention
NIST-800-53r5:AU-12           Audit record generation
NIST-800-171r3:03.03.01       Event logging
NIST-800-171r3:03.03.02       Audit record content
NIST-800-171r3:03.03.03       Audit record generation and retention
NIST-800-171r3:03.03.04       Response to logging process failures
NIST-800-171r3:03.03.05       Review, analysis, reporting
NIST-800-171r3:03.03.06       Reduction and report generation
NIST-800-171r3:03.03.07       Time stamps
NIST-800-171r3:03.03.08       Protection of audit information
CMMC-L2-800-171r2:3.3.1       Create and retain audit logs (Rev 2 numbering; unverified)
ISO-27001-2022:A.8.15         Logging
ISO-27001-2022:A.8.16         Monitoring activities
ISO-27001-2022:A.8.17         Clock synchronization
ISO-27001-2022:A.5.28         Collection of evidence
NYDFS-500-2023:500.6(a)       Audit trail systems
NYDFS-500-2023:500.6(b)       Keep audit trail records 5 years
CJIS-6.1:AU-2                 Event logging
CJIS-6.1:AU-3                 Content of audit records
CJIS-6.1:AU-3(1)              Additional audit information
CJIS-6.1:AU-3(3)              Limit personal information in audit records
CJIS-6.1:AU-5                 Alert within 1 hour of logging failure
CJIS-6.1:AU-6                 Review weekly
CJIS-6.1:AU-8                 Time stamps, hundredths of a second, UTC
CJIS-6.1:AU-9                 Protect audit information
CJIS-6.1:AU-9(4)              Limit management to audit and security admins
CJIS-6.1:AU-11                Retain at least 1 year
CJIS-6.1:AU-12                Audit record generation
```
