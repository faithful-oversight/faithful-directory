## Summary

<!-- What changes, and why. Link the issue if there is one. -->

## Type of change

- [ ] Feature
- [ ] Fix
- [ ] Documentation
- [ ] Build, CI, or tooling
- [ ] Security hardening

## Checklist

- [ ] The title follows Conventional Commits, for example `fix(ldapx): reject unescaped DN characters`.
- [ ] Every commit is signed off (`git commit -s`).
- [ ] `scripts/check.sh all` passes locally.
- [ ] Tests cover the change, including a fuzz test for any parser or untrusted-input path.
- [ ] `CHANGELOG.md` has an entry under `Unreleased`.
- [ ] Docs, ADRs, and the threat model are updated if behavior changed.
- [ ] Only the paths this change owns are edited (see `docs/engineering/phase-0-plan.md`).
- [ ] Test data is synthetic. No real organization's data appears anywhere in this change.

## What was not verified

<!-- List anything you could not test or confirm. Write "Nothing" if everything was verified. -->
