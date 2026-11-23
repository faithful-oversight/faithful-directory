# Contributing

Thank you for helping. This guide explains how to set up the project, what every change must pass, and how changes are reviewed. The engineering contracts that every change follows are in the [Phase 0 plan](docs/engineering/phase-0-plan.md).

## Ground rules

- **Synthetic data only.** Never commit real directory exports, logs, account names, hostnames, or any other data from a real organization, including in issues, tests, or screenshots.
- **Your own work only.** Contribute only code and text you have the right to submit. Do not contribute anything that belongs to an employer or client.
- **One change per pull request.** Small, focused pull requests are reviewed faster.
- **Standard library only.** The module has no third-party dependencies in phase 0. A dependency needs an architecture decision record (ADR) and a reason in the pull request.

## Developer Certificate of Origin

Every commit must be signed off to certify the [Developer Certificate of Origin](https://developercertificate.org/). Add the sign-off with `git commit -s`, which appends a line like this:

```text
Signed-off-by: Your Name <you@example.com>
```

The name and email must match the commit author. The pipeline rejects commits without a valid sign-off once it is enabled. Pull requests are squash-merged, so the sign-offs on a pull request's own commits are what the check reads.

## Set up

Requirements:

- Go 1.24 or newer, as set in `go.mod`.
- Git, with a full clone rather than a shallow one (`--depth`), so history-based checks can read every commit.
- Bash 4 or newer for `scripts/check.sh`.

```shell
git clone https://github.com/faithful-oversight/faithful-directory.git
cd faithful-directory
go build ./...
```

## Run the checks

Run the full suite before you open a pull request:

```shell
scripts/check.sh all
```

Run one stage at a time with `scripts/check.sh <stage>`. The stage names are defined in `scripts/check.sh`. Continuous integration runs the same script once the `FD_CI_ENABLED` repository variable is `true`.

## Code standards

- **Layout:** `cmd/<binary>/main.go` stays thin. Logic lives in `internal/<package>`. There is no `pkg/` until there is a public API.
- **Headers:** every Go source file starts with these two lines:

  ```go
  // SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
  // SPDX-License-Identifier: Apache-2.0
  ```

- **Package docs:** each package has a `doc.go` that explains its purpose, its invariants, and any threat-relevant behavior.
- **Errors:** wrap with `%w`. Export sentinel errors where callers branch on them. Do not use `panic` outside `main` initialization. Do not ignore errors.
- **Context:** any function that does I/O or may block takes `context.Context` as its first argument.
- **Logging:** use `log/slog` only, through `internal/logging`, which redacts secrets. Never log secrets, tokens, passwords, or full request bodies.
- **Audit:** every state-changing operation emits an audit event as specified in [audit-events.md](docs/architecture/audit-events.md).
- **Determinism:** no wall-clock time or randomness inside logic without an injectable clock or reader, so tests are reproducible.
- **Untrusted input:** treat every field as text until it is validated. Never evaluate input.

## Tests and fuzzing

- Tests are table-driven, use `t.Parallel()` where it is safe, and run with `-race -shuffle=on`.
- Every parser, and every function that handles untrusted input, has a native Go fuzz test.
- Coverage: 90% statement coverage per package. The packages `internal/audit`, `internal/ldapx`, `internal/logging`, and the server's security middleware need 95%. See [ADR 0012](docs/adr/0012-go-engineering-baseline.md).
- New behavior needs tests. A test must prove the behavior it claims. Never skip a test to make a check pass.

## Commit messages and pull request titles

Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/). Allowed types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`, `revert`, `security`.

```text
fix(ldapx): reject unescaped characters in DN values
```

Pull requests are squash-merged, so the pull request title becomes the commit message on `main`. The pipeline checks the title format.

## Documentation standards

- Write in plain, direct language.
- Update the docs, the `Unreleased` section of `CHANGELOG.md`, and the threat model when behavior changes.
- Record significant design decisions as architecture decision records in `docs/adr/`.

## Review

All changes reach `main` through a pull request. A pull request can merge only when every required check passes and every review conversation is resolved. The maintainer reviews each pull request before merging.

A pull request runs its own copy of the workflows in `.github/workflows/` and of the scripts in `scripts/`. The maintainer therefore reads every change to those paths line by line, and approves workflow runs of outside contributors before they start.

## License

By contributing, you agree that your contributions are licensed under the [Apache License, Version 2.0](LICENSE).
