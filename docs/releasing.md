# Releasing

Releases are made only by the release workflow. Nobody builds or uploads release artifacts by hand. No release exists yet: Phase 0 is not released (see [limitations](limitations.md)).

## Versioning

The project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The version is the `X.Y.Z` given to the workflow, and it must have a dated section in `CHANGELOG.md`. The build writes it, the commit and the commit date into the binaries through `-X` flags on `internal/version.Version`, `internal/version.Commit` and `internal/version.Date`. No file in the repository holds a version number.

## Before the first release

Every workflow does nothing until the repository variable `FD_CI_ENABLED` is `true`. The release also needs a green `ci.yml` run on the release commit on `main`, so CI must be on and passing first. See the activation steps in [the pipeline document](engineering/pipeline.md).

## Steps

1. Open a pull request titled `chore(release): X.Y.Z` that renames the `Unreleased` section of `CHANGELOG.md` to `[X.Y.Z] - YYYY-MM-DD` and adds a new empty `Unreleased` section.
2. Merge it after every check passes, and let `ci.yml` finish on `main`.
3. In the **Actions** tab, choose **Release**, then **Run workflow** on `main`, and give the version as `X.Y.Z`.
4. Review the draft release the workflow creates, then publish it by hand. Publishing creates the `vX.Y.Z` tag.

## What the workflow does

1. **Preflight.** Confirms it runs on `main`, checks the version format, the dated changelog section and that the tag is free, and reads the repository's real visibility from GitHub (never from a variable). It then requires the latest completed `ci.yml` run on exactly this commit to have succeeded, with its **All checks passed** job green. An older success does not count. If a run is still going, preflight waits for up to 20 minutes.
2. **Checks.** Runs all of `ci.yml` again as a reusable workflow, and the macOS tests in parallel.
3. **Build.** Builds the binaries twice without any restored Go cache and stops unless both builds match byte for byte. Writes CycloneDX software bills of materials and `SHA256SUMS`. Every later job publishes these same bytes and checks them against `SHA256SUMS` after download. Nothing is rebuilt.
4. **Sign** (public repositories only). Signs `SHA256SUMS` with `cosign sign-blob`, keyless, using the workflow's OIDC identity, and verifies the signature at once. Keyless signing writes to the public Sigstore transparency log, so a private repository skips this step and its release carries `SHA256SUMS` only.
5. **Draft.** Creates a draft GitHub release, or reuses an existing draft, and uploads any missing assets, with the changelog section as the notes. An asset that already exists must have the same SHA-256 as the build, or the workflow stops.

The publishing steps are in `scripts/publish_release.py` and the preflight checks in `scripts/release_preflight.py` and `scripts/check_ci_runs.py`. Each has tests under `scripts/tests`.

## If a release fails partway

Run the workflow again on the same commit. Each step checks the real state rather than assuming it: missing uploads are added, existing files are checked against the build, and nothing that differs is replaced. If anything already uploaded differs from the build, the workflow stops and says what differs.

## Scheduled checks stop on a quiet repository

GitHub turns off scheduled workflows in a public repository after 60 days without repository activity. The nightly run in `ci.yml`, the weekly CodeQL run and the weekly Scorecard run then stop without notice. Dependabot is separate and keeps running. After a quiet stretch, open the **Actions** tab, turn on any workflow that GitHub turned off, and start **CI** by hand with **Run workflow** (tick **deep** to run the nightly checks).

## While the repository is private

On the GitHub Team plan, a private repository has no CodeQL results, secret scanning, private vulnerability reporting or artifact attestations, and environment required reviewers are public-only. Keyless signing is skipped (see step 4). Actions minutes count against the plan's monthly allowance, so the nightly run stays off while private (`FD_CI_NIGHTLY_ENABLED`). Going public turns signing on automatically, because the workflow reads the real visibility.

## Verifying a release

```shell
sha256sum --check SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/faithful-oversight/faithful-directory/.github/workflows/release.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
```

The `cosign` check applies only to releases made while the repository is public.
