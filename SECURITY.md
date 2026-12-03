# Security policy

## Supported versions

Only the latest release receives security fixes. Until the first release, the `main` branch is the only supported version.

| Version | Supported |
| --- | --- |
| Latest release | Yes |
| `main` before the first release | Yes |
| Older releases | No |

## Reporting a vulnerability

Please report security problems privately. Do not open a public issue, discussion, or pull request.

While the repository is private, send the report directly to the maintainer. Once the repository is public, use GitHub private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. If that option is not available, email <opensource@faithfuloversight.com> with "SECURITY" in the subject.

Include:

- A description of the problem and its impact.
- Steps to reproduce, using synthetic data only.
- The version or commit you tested.

Never include real directory exports, logs, credentials, or other data from a real organization.

## What to expect

- Acknowledgement within 5 business days.
- An initial assessment within 10 business days.
- Coordinated disclosure: a fix, a release, and a published advisory, with credit to you unless you prefer otherwise.

## Scope

In scope: this repository's code, its release artifacts (binary, container, Helm chart, and appliance image), and its build pipeline.

Out of scope: problems in third-party dependencies (report those upstream), and findings that require an attacker who already controls the operator's machine or an administrator's own directory rights.

## Security design

See [docs/architecture/threat-model.md](docs/architecture/threat-model.md) for the threat model and the controls in place, and [docs/architecture/audit-events.md](docs/architecture/audit-events.md) for how security-relevant actions are recorded.
