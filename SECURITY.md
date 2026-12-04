# Security policy

## Supported versions

No release is supported, because nothing has been released yet. Security reports about the current development branches (`integration/v1` and `main`) are welcome, and fixes are best effort.

## Reporting a vulnerability

Please report security problems privately. Do not open a public issue, discussion, or pull request.

Use GitHub private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. If that option is not available, email <opensource@faithfuloversight.com> with "SECURITY" in the subject.

Include:

- A description of the problem and its impact.
- Steps to reproduce, using synthetic data only.
- The version or commit you tested.

Never include real directory exports, logs, credentials, or other data from a real organization.

## What to expect

This is a volunteer-maintained project, so these are aims, not guarantees.

- We aim to acknowledge your report within 5 business days.
- We aim to give an initial assessment within 10 business days.
- Where we confirm the issue, we aim to provide a fix or mitigation, and to publish an advisory with credit to you unless you prefer otherwise.

## Research rules

- Test only on instances you run yourself, using synthetic data.
- Do not access, change or keep data that is not yours.
- Do not disclose the problem publicly before a fix is available or a date we have agreed with you.

## Scope

In scope: this repository's code, its release artifacts (binary, container, Helm chart, and appliance image), and its build pipeline.

Out of scope: problems in third-party dependencies (report those upstream), and findings that require an attacker who already controls the operator's machine or an administrator's own directory rights.

## Security design

See the threat model's section [Phase 0: what the code mitigates today, and what remains](docs/architecture/threat-model.md#phase-0-what-the-code-mitigates-today-and-what-remains) for what the code does today, and [docs/limitations.md](docs/limitations.md) for what it does not do. [docs/architecture/audit-events.md](docs/architecture/audit-events.md) is the target design for recording security-relevant actions.
