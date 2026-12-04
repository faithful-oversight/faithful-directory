/* Faithful Directory — synthetic sample data. Every name, domain and number is invented. */
window.FD = window.FD || {};
FD.data = {
  org: { name: "Harborview Logistics", forest: "harborview.example", domains: ["hq.harborview.example", "plant.harborview.example", "lab.harborview.example"], version: "1.4.1" },

  roles: [
    { id: "employee", label: "Employee", who: "Priya Shah", ini: "PS", hint: "Her own access and account" },
    { id: "approver", label: "Approver", who: "Daniel Ortiz", ini: "DO", hint: "Finance manager, owns Finance Budget" },
    { id: "helpdesk", label: "Help desk", who: "Jules Okonkwo", ini: "JO", hint: "Only what INT-014 allows" },
    { id: "admin", label: "Directory admin", who: "Mara Chen", ini: "MC", hint: "Runs the directory" },
    { id: "security", label: "Security analyst", who: "Sam Whitaker", ini: "SW", hint: "Owns intents and posture" },
    { id: "auditor", label: "Auditor", who: "Helen Cho", ini: "HC", hint: "Evidence, no changes" },
    { id: "leader", label: "Leadership", who: "Evan Park", ini: "EP", hint: "Posture, not approvals" },
    { id: "operator", label: "Platform operator", who: "Ravi Menon", ini: "RM", hint: "Keeps the platform healthy" }
  ],

  people: [
    { id: "pshah", name: "Priya Shah", title: "Financial Analyst", dept: "Finance", site: "HQ", manager: "dortiz", tier: 2, status: "Enabled", mfa: "Passkey", pwdAge: 41, lastSignIn: "Today 07:42", accounts: ["AD hq", "Okta", "Entra"], groups: ["FIN-All", "FIN-Reports-RO", "VPN-Users"], risk: [] },
    { id: "dortiz", name: "Daniel Ortiz", title: "Finance Manager", dept: "Finance", site: "HQ", manager: "epark", tier: 2, status: "Enabled", mfa: "Passkey", pwdAge: 12, lastSignIn: "Today 08:05", accounts: ["AD hq", "Okta", "Entra"], groups: ["FIN-All", "FIN-Budget-Owners", "FIN-Approvers", "VPN-Users"], risk: [] },
    { id: "mlee", name: "Marcus Lee", title: "Account Executive", dept: "Sales", site: "Chicago", manager: "kwu", tier: 2, status: "Locked", mfa: "Push", pwdAge: 88, lastSignIn: "Yesterday 17:12", accounts: ["AD hq", "Okta"], groups: ["SALES-All", "CRM-Users", "VPN-Users"], risk: ["Locked 3 times today"] },
    { id: "anguyen", name: "Alicia Nguyen", title: "Line Lead", dept: "Manufacturing", site: "Plant-B", manager: "rbrooks", tier: 2, status: "Enabled", mfa: "Push", pwdAge: 30, lastSignIn: "Today 06:01", accounts: ["AD plant", "Okta"], groups: ["MFG-PlantB", "Shift-Calendar", "VPN-Plant"], risk: [] },
    { id: "oblake", name: "Owen Blake", title: "Domain Administrator", dept: "IT", site: "HQ", manager: "mchen", tier: 0, status: "Enabled", mfa: "FIDO2 key", pwdAge: 19, lastSignIn: "Today 09:10", accounts: ["AD hq", "Entra"], groups: ["IT-Admins", "PAW-Users"], risk: ["Eligible for Domain Admins (JIT)"] },
    { id: "tbaker", name: "Tom Baker", title: "Marketing Specialist", dept: "Marketing", site: "HQ", manager: "lgarcia", tier: 2, status: "Enabled", mfa: "Push", pwdAge: 63, lastSignIn: "Today 08:44", accounts: ["AD hq", "Okta", "Entra"], groups: ["MKT-All", "IT-Ops-Legacy"], risk: ["IT-Ops-Legacy unused 311 days; grants local admin on 12 servers"] },
    { id: "svc-print-plantb", name: "svc-print-plantb", title: "Plant print spooler", dept: "Service", site: "Plant-B", manager: "mchen", tier: 1, status: "Enabled", mfa: "n/a", pwdAge: 412, lastSignIn: "4 days ago (interactive)", accounts: ["AD plant"], groups: ["Print-Operators"], risk: ["Interactive logon allowed (INT-008 drift)", "Password 412 days old"] },
    { id: "mchen", name: "Mara Chen", title: "Identity Engineer", dept: "IT", site: "HQ", manager: "epark", tier: 1, status: "Enabled", mfa: "FIDO2 key", pwdAge: 27, lastSignIn: "Today 07:05", accounts: ["AD hq", "Okta", "Entra"], groups: ["IT-All", "IAM-Team", "PAW-Users"], risk: [] },
    { id: "jokonkwo", name: "Jules Okonkwo", title: "Service Desk Analyst", dept: "IT", site: "HQ", manager: "mchen", tier: 2, status: "Enabled", mfa: "Passkey", pwdAge: 35, lastSignIn: "Today 07:58", accounts: ["AD hq", "Okta", "Entra"], groups: ["IT-All", "HD-Operators"], risk: [] },
    { id: "swhitaker", name: "Sam Whitaker", title: "Security Analyst", dept: "Security", site: "HQ", manager: "epark", tier: 1, status: "Enabled", mfa: "FIDO2 key", pwdAge: 14, lastSignIn: "Today 07:40", accounts: ["AD hq", "Okta", "Entra"], groups: ["SEC-All", "SOC-Analysts"], risk: [] },
    { id: "kwu", name: "Kim Wu", title: "Sales Director", dept: "Sales", site: "Chicago", manager: "epark", tier: 2, status: "Enabled", mfa: "Passkey", pwdAge: 22, lastSignIn: "Today 08:30", accounts: ["AD hq", "Okta", "Entra"], groups: ["SALES-All", "SALES-Approvers"], risk: [] }
  ],

  packages: [
    { id: "pkg-fin-budget", name: "Finance Budget (read)", resource: "\\\\fs01\\finance\\budget", rights: "Read", group: "FIN-Budget-RO", owner: "Daniel Ortiz", ownerId: "dortiz", expiry: "90 days", intent: "INT-021", eligible: "Finance", keywords: ["budget", "finance", "forecast", "fy27"] },
    { id: "pkg-fin-reports", name: "Finance Reports (read)", resource: "Power BI · Finance workspace", rights: "Viewer", group: "FIN-Reports-RO", owner: "Daniel Ortiz", ownerId: "dortiz", expiry: "180 days", intent: "INT-021", eligible: "Finance", keywords: ["report", "power bi", "dashboard"] },
    { id: "pkg-tableau", name: "Tableau Finance", resource: "Tableau · Finance site", rights: "Explorer", group: "APP-Tableau-Finance", owner: "Daniel Ortiz", ownerId: "dortiz", expiry: "180 days", intent: "INT-021", eligible: "Finance", keywords: ["tableau", "analytics"], suggested: true },
    { id: "pkg-vpn-field", name: "Field VPN", resource: "VPN · Field profile", rights: "Connect", group: "VPN-Field", owner: "Mara Chen", ownerId: "mchen", expiry: "30 days", intent: "INT-021", eligible: "Everyone", keywords: ["vpn", "remote", "travel"] }
  ],

  intents: [
    { id: "INT-014", sentence: "Help desk may unlock and reset anyone who is not privileged. Resetting a privileged account takes the person's manager and someone in Security.", owner: "Sam Whitaker", version: 12, updated: "2026-10-30",
      effects: ["Unlock and reset apply to Tier 2 people only.", "A privileged reset opens a 24-hour approval: manager, then Security.", "Every reset records this intent's ID and the caller-verification proof."],
      drift: { text: "The directory still lets HD-Operators reset passwords on OU=Admins, which includes 3 Domain Admin accounts. That grant is not in this intent.", objects: ["OU=Admins,DC=hq", "HD-Operators"], fix: "Remove 'Reset Password' for HD-Operators on OU=Admins" },
      cedar: 'permit (\n  principal in Role::"helpdesk",\n  action in [Action::"unlock", Action::"reset"],\n  resource is Person\n) when { resource.tier == 2 && context.verified };' },
    { id: "INT-021", sentence: "People may request access packages they are eligible for. The resource owner decides, and access ends when the package's time runs out.", owner: "Mara Chen", version: 7, updated: "2026-11-02",
      effects: ["Eligibility comes from department and site.", "The package owner approves; no one approves their own request.", "Access is removed automatically at expiry, with a reminder 7 days before."],
      drift: null,
      cedar: 'permit (\n  principal,\n  action == Action::"request",\n  resource is AccessPackage\n) when { resource.eligible.contains(principal.department) };' },
    { id: "INT-008", sentence: "Service accounts cannot sign in interactively. A named break-glass account is the only exception, and using it alerts Security.", owner: "Sam Whitaker", version: 3, updated: "2026-09-18",
      effects: ["Deny interactive and remote interactive logon for service accounts.", "Break-glass has a sealed password and alerts on use.", "Drift here becomes a proposed flight, not a ticket."],
      drift: { text: "svc-print-plantb still has 'Allow log on locally' and signed in interactively 4 days ago.", objects: ["svc-print-plantb"], fix: "Deny interactive logon for svc-print-plantb" },
      cedar: 'forbid (\n  principal is ServiceAccount,\n  action == Action::"interactiveLogon",\n  resource\n) unless { principal.breakGlass };' },
    { id: "INT-002", sentence: "Nobody holds Domain Admin all the time. Admins borrow it for up to four hours with two approvals.", owner: "Sam Whitaker", version: 9, updated: "2026-10-12",
      effects: ["Domain Admins has no permanent human members.", "Elevation lasts at most 4 hours and needs two approvers from Security.", "Sessions are logged and alert the SOC in real time."],
      drift: null, cedar: 'permit (\n  principal in Role::"tier0-admin",\n  action == Action::"elevate",\n  resource == Group::"Domain Admins"\n) when { context.approvals >= 2 && context.duration <= duration("4h") };' },
    { id: "INT-017", sentence: "When someone leaves, all their access ends within one hour of HR closing their record.", owner: "Mara Chen", version: 5, updated: "2026-08-21",
      effects: ["Disable AD, Okta and Entra accounts; revoke sessions.", "Remove group memberships and forward mail to the manager.", "Undo is available for 30 days."],
      drift: null, cedar: '// leaver workflow: triggered by HR event, no human permission needed' },
    { id: "INT-030", sentence: "A new hire in Manufacturing receives mail, plant VPN and the shift calendar. Anything else waits for their manager to ask.", owner: "Mara Chen", version: 4, updated: "2026-07-30",
      effects: ["Joiner flight adds Mail, VPN-Plant and the site's shift group.", "Anything further is a request to the manager.", "Leavers lose these the day HR closes the record."],
      drift: null, cedar: '// birthright rule: department == "Manufacturing"' },
    { id: "INT-011", sentence: "Help desk may retrieve a LAPS password or BitLocker key with a ticket and step-up sign-in. The secret rotates after use.", owner: "Sam Whitaker", version: 2, updated: "2026-11-10",
      effects: ["Requires a ticket number and phishing-resistant step-up.", "Secret shown for 10 minutes, then rotated by a flight.", "Every retrieval alerts Security."],
      drift: null, cedar: 'permit (\n  principal in Role::"helpdesk",\n  action == Action::"retrieveSecret",\n  resource is Computer\n) when { context.ticket != "" && context.stepUp && resource.tier == 2 };' }
  ],

  flights: [
    { id: "FLT-1842", kind: "directory", title: "Expire plant passwords that never expire", scope: "4 of 23 accounts · plant.harborview.example", stage: "canary", intent: "INT-014", trace: "FD-24088", started: "Today 07:30", by: "Mara Chen",
      summary: "Four plant accounts now expire in 14 days. The other nineteen wait until the canary passes.",
      gates: [{ l: "Lockout rate", v: "0.4%", lim: "2.0%", p: 20, s: "ok" }, { l: "Replication lag", v: "11 s", lim: "60 s", p: 18, s: "ok" }, { l: "Auth failure change", v: "+0.1%", lim: "+2.0%", p: 5, s: "ok" }, { l: "LDAPS probe", v: "18 ms", lim: "answering", p: 10, s: "ok" }] },
    { id: "FLT-1840", kind: "release", title: "Faithful Directory 1.4.2", scope: "1 of 3 nodes", stage: "canary", intent: null, trace: "FD-24090", started: "Today 06:00", by: "Ravi Menon",
      summary: "node-3 runs 1.4.2 with 10% of traffic. The watch window ends in 9 minutes.",
      gates: [{ l: "LDAPS bind", v: "ok", lim: "ok", p: 100, s: "ok" }, { l: "Kerberos", v: "ok", lim: "ok", p: 100, s: "ok" }, { l: "API p95", v: "142 ms", lim: "300 ms", p: 47, s: "ok" }, { l: "Event delivery", v: "0 backlog", lim: "1,000", p: 2, s: "ok" }] },
    { id: "FLT-1839", kind: "certificate", title: "Renew the NPS certificate", scope: "nps-01.hq.harborview.example", stage: "observe", intent: null, trace: "FD-24079", started: "Yesterday 22:00", by: "automatic",
      summary: "New certificate issued by the internal CA. The old one stays valid for overlap while RADIUS clients reconnect.",
      gates: [{ l: "RADIUS auth", v: "ok", lim: "ok", p: 100, s: "ok" }, { l: "Probe from Plant-A", v: "22 ms", lim: "answering", p: 12, s: "ok" }, { l: "Overlap left", v: "71 h", lim: "72 h", p: 98, s: "warn" }] },
    { id: "FLT-1831", kind: "posture", title: "Remove unconstrained delegation from APP-07", scope: "APP-07$", stage: "rolledback", intent: null, trace: "FD-24051", started: "Nov 19", by: "Sam Whitaker",
      summary: "Auth failures for the payroll service crossed the gate 6 minutes after the change. Faithful Directory restored the setting automatically.",
      gates: [{ l: "Auth failure change", v: "+4.8%", lim: "+2.0%", p: 100, s: "crit" }, { l: "Service errors", v: "212", lim: "50", p: 100, s: "crit" }] },
    { id: "FLT-1828", kind: "directory", title: "Joiner: Andre Okafor (Finance)", scope: "1 person · 6 groups · mailbox", stage: "promoted", intent: "INT-030", trace: "FD-24040", started: "Nov 18", by: "HR event",
      summary: "Account created in AD, synced to Okta and Entra, birthright groups added, read back and verified.",
      gates: [{ l: "Read-back", v: "match", lim: "match", p: 100, s: "ok" }] }
  ],

  findings: [
    { id: "F-101", sev: "crit", title: "Unconstrained delegation on 3 servers", area: "Delegation", attack: "T1558", refs: ["CIS 2.3.x", "STIG V-243466"], count: 3, impact: "Anyone who signs in to these servers leaves a reusable ticket behind, including admins.", intent: "INT-002" },
    { id: "F-102", sev: "warn", title: "Help desk can reset Domain Admins", area: "Privileged access", attack: "T1098", refs: ["NIST AC-6"], count: 3, impact: "Drift from INT-014: a help desk account takeover becomes a domain takeover.", intent: "INT-014" },
    { id: "F-103", sev: "warn", title: "krbtgt password is 412 days old", area: "Kerberos", attack: "T1558.001", refs: ["MS baseline"], count: 1, impact: "Forged tickets stay valid longer than they should.", intent: null },
    { id: "F-104", sev: "warn", title: "ESC1-vulnerable certificate template", area: "AD CS", attack: "T1649", refs: ["CIS 18.x"], count: 1, impact: "A requester can name any subject and get a certificate for a Domain Admin.", intent: null },
    { id: "F-105", sev: "warn", title: "Service account allows interactive logon", area: "Account hygiene", attack: "T1078", refs: ["STIG V-243477"], count: 1, impact: "Drift from INT-008.", intent: "INT-008" },
    { id: "F-106", sev: "info", title: "7 Kerberoastable service accounts", area: "Kerberos", attack: "T1558.003", refs: ["MS baseline"], count: 7, impact: "Convert to gMSA to remove the offline cracking risk.", intent: null },
    { id: "F-107", sev: "info", title: "LAPS coverage 94%", area: "Account hygiene", attack: "T1078.003", refs: ["MS baseline"], count: 212, impact: "212 workstations have no rotated local admin password.", intent: "INT-011" }
  ],

  requests: [
    { id: "FD-24102", who: "tbaker", pkg: "pkg-vpn-field", reason: "Trade show in Denver next week", status: "pending", approver: "Mara Chen", at: "Today 08:51" },
    { id: "FD-24096", who: "pshah", pkg: "pkg-fin-reports", reason: "Month-end close", status: "active", approver: "Daniel Ortiz", at: "Nov 14", expires: "May 13, 2027" },
    { id: "FD-24110", who: "anguyen", pkg: "pkg-fin-budget", reason: "Plant-B budget review", status: "pending", approver: "Daniel Ortiz", at: "Today 07:58" }
  ],

  cases: [
    { id: "C-5521", who: "mlee", kind: "Locked out", channel: "Phone", wait: "00:52", live: true },
    { id: "C-5520", who: "anguyen", kind: "New phone, MFA re-enroll", channel: "Chat", wait: "03:10" },
    { id: "C-5518", who: "oblake", kind: "Password reset request", channel: "Ticket", wait: "11m", blocked: "Tier 0 account: INT-014 requires manager + Security" },
    { id: "C-5516", who: "tbaker", kind: "BitLocker recovery key for HV-LT-0412", channel: "Ticket", wait: "24m" }
  ],

  activity: [
    { t: "09:18", text: "Joiner flight promoted for Andre Okafor", sub: "AD + Okta + Entra · 6 groups · verified", trace: "FD-24040", s: "ok" },
    { t: "09:12", text: "Owen Blake borrowed Domain Admin for 30 min", sub: "INT-002 · 2 approvals · SOC notified", trace: "FD-24097", s: "info" },
    { t: "09:05", text: "Help desk unlocked Marcus Lee", sub: "INT-014 · caller verified by push", trace: "FD-24099", s: "ok" },
    { t: "08:57", text: "AdminSDHolder changed outside Faithful Directory", sub: "Reverted by flight FLT-1841 · owner notified", trace: "FD-24095", s: "warn" },
    { t: "08:40", text: "TLS certificate for the console renewed", sub: "ACME · no downtime", trace: "FD-24093", s: "ok" }
  ],

  certs: [
    { name: "directory.harborview.example", use: "Console", issuer: "ACME · internal step-ca", days: 60, mode: "Automatic" },
    { name: "nps-01.hq.harborview.example", use: "RADIUS", issuer: "AD CS · Harborview Issuing CA", days: 365, mode: "Flight FLT-1839" },
    { name: "LDAPS trust (3 domains)", use: "Directory connector", issuer: "AD CS", days: 212, mode: "Monitored" },
    { name: "Node mTLS (3)", use: "Cluster", issuer: "Built-in CA", days: 1, mode: "Rotates daily" },
    { name: "siem-hec.harborview.example", use: "SIEM", issuer: "Let's Encrypt", days: 9, mode: "Renewing" }
  ],

  connectors: [
    { name: "hq.harborview.example", type: "Active Directory", status: "ok", sync: "12 s ago", detail: "6 DCs · LDAPS + Kerberos · delegated on 14 OUs" },
    { name: "plant.harborview.example", type: "Active Directory", status: "ok", sync: "9 s ago", detail: "5 DCs · LDAPS + Kerberos" },
    { name: "lab.harborview.example", type: "Active Directory", status: "warn", sync: "14 min ago", detail: "3 DCs · LAB-DC2 replication lagging" },
    { name: "harborview.okta.com", type: "Okta", status: "ok", sync: "40 s ago", detail: "OAuth service app · 6 scopes" },
    { name: "Harborview tenant", type: "Microsoft Entra ID", status: "ok", sync: "1 min ago", detail: "Certificate credential · Graph delta" },
    { name: "Workday", type: "HR source", status: "ok", sync: "5 min ago", detail: "Joiner, mover, leaver events" },
    { name: "ServiceNow", type: "ITSM", status: "ok", sync: "live", detail: "Ticket checks and updates" },
    { name: "Windows agent (HV-MGT-01)", type: "Agent", status: "ok", sync: "live", detail: "gMSA · JEA · GPO, AD CS, LAPS tasks" }
  ],

  siem: [
    { name: "Splunk HEC", fmt: "OCSF", rate: "1.2k/s", backlog: 0, status: "ok" },
    { name: "Microsoft Sentinel", fmt: "OCSF", rate: "1.2k/s", backlog: 0, status: "ok" },
    { name: "CrowdStrike Falcon", fmt: "OCSF", rate: "1.2k/s", backlog: 0, status: "ok" },
    { name: "Elastic", fmt: "OCSF", rate: "0/s", backlog: 38214, status: "warn" },
    { name: "Syslog (QRadar)", fmt: "CEF over TLS", rate: "1.2k/s", backlog: 0, status: "ok" },
    { name: "Object archive", fmt: "Parquet · object lock", rate: "hourly", backlog: 0, status: "ok" }
  ],

  metrics: { health: 87, healthDelta: 6, identities: 48213, users: 31902, devices: 14588, service: 1723, standingPriv: 0, tier0: 23, pendingDecisions: 2, flightsActive: 3, driftOpen: 2 }
};
