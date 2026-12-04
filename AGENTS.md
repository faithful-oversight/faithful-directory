# Rules for AI coding agents

These rules apply to every AI assistant working in this repository. Human contributors follow [CONTRIBUTING.md](CONTRIBUTING.md), which also applies to agents.

## Session start and handoff

1. When resuming work, read `CHECKPOINT.md` first. It records what is done, what is next, and anything half-done.
2. At the start of a session, and after several hours, fetch `main`, read what changed since the last checkpoint, and list the open pull requests. Work from the latest version, never from a stale copy.
3. Update `CHECKPOINT.md` before ending a session.

## Workflow

1. Fetch `main` before starting. Work from the latest version, never a stale copy.
2. Work on a branch named `<agent>/<topic>`, for example `claude/csv-parser`. Never push to `main`.
3. Edit only the paths your workstream owns. The ownership map is in [docs/engineering/phase-0-plan.md](docs/engineering/phase-0-plan.md).
4. Sign off every commit (`git commit -s`) and end the message with a `Co-Authored-By` trailer naming the model actually used.
5. Run `scripts/check.sh all` and fix every failure before opening a pull request.
6. Update `CHANGELOG.md` under `Unreleased`, and the docs and threat model where behavior changed, in the same pull request as the change.
7. Open a pull request with a Conventional Commits title. Fill in every section of the pull request template. End the description with a handoff: the reviewed `main` commit, files changed, unresolved items, validation done, and the proposed next action.

## Reviews

- Claude builds and fixes. ChatGPT and Grok are independent reviewers with the same role. Reviewers report findings and do not edit product code.
- Each finding ID names its reviewer. ChatGPT uses `R<round>` (for example `PR1-R2-01`). Grok uses `G<round>` (for example `PR1-G1-01`).
- Every finding is checked in the code. It is then accepted or disputed with evidence, and recorded in `docs/reviews/` with its fix commit and proving test.
- A pull request is ready when Filip is satisfied with the results of the review waves. The merge decision is his.

## Hard rules

- Never commit secrets, real organization data, or anything derived from an employer's or client's code, data, or methods.
- Fixtures are synthetic. Use example domains such as `example.com` and `corp.example`.
- Never weaken a check to make it pass: no lowering the coverage threshold, no broad lint ignores, no skipped tests, and no unpinned actions. If a rule is wrong, change it in its own pull request and explain why.
- Standard library only until an architecture decision record adds a dependency.
- Never add a dependency without stating why in the pull request. Runtime dependencies must use a license on the allow list that the license check in `scripts/` enforces.
- Every change to a directory goes through the change engine described in [docs/architecture/overview.md](docs/architecture/overview.md). Unless an architecture decision record says otherwise, the product makes no outbound network connections beyond the configured directories, connectors, and SIEM forwarding.
- Record decisions in `docs/adr/`. Chat and commit messages alone are not enough.
- State what you did not verify. Do not claim a feature works without a test that proves it.
