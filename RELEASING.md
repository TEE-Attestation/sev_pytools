# Releasing sev_pytools

Versions change only in a release PR. Feature and fix PRs add a line under
`## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) and leave the version alone,
so `main` reports the last released version between releases. TAS installs
this package from git tags, never from `main`.

## Choosing the version

Decide from the `[Unreleased]` section when you release, not per PR:

| Bump | When |
|-------|------|
| patch | only fixes, documentation or internal changes |
| minor | backwards-compatible additions (new functions, parameters with defaults, processor families, CLI options) |
| major | anything that breaks the public surface: the Python API exported from `sev_pytools/__init__.py` (TAS imports it), the module paths TAS patches in tests, the policy JSON rules, the CLIs (`sev-fetch`, `sev-print`, `sev-verify`, `sev-verify-tas`) and their exit codes, the certificate cache layout |

## Release PR: `chore(release): X.Y.Z`

1. `setup.py` (`version`) and `sev_pytools/__init__.py` (`__version__`).
2. `CHANGELOG.md`: rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD` and add
   a new, empty `## [Unreleased]` above it.
3. `bash scripts/check_versions.sh` and `pytest`. CI runs both and fails the PR
   if steps 1–2 disagree.
4. Merge into `main`.

## Tag and publish

1. GitHub → Releases → *Draft a new release*: create tag `vX.Y.Z` on `main`,
   title `sev_pytools X.Y.Z`, notes = the `[X.Y.Z]` section of the changelog.
   Alternatively tag locally and pick the existing tag in the UI:
   `git tag -a vX.Y.Z -m "sev_pytools X.Y.Z" && git push upstream vX.Y.Z`.
2. CI runs on the tag; `check_versions.sh` fails if the tag and the version
   disagree.
3. TAS picks the new tag up in its next release PR (README, CI and
   `scripts/quickrun.sh` pins plus its `docs/COMPATIBILITY.md` row); it is not
   updated automatically.

## Hotfix for an earlier release

If `main` already carries unreleased features, branch `release/X.Y` from tag
`vX.Y.Z`, cherry-pick the fix, open the release PR against that branch, tag
from it and add the changelog entry to `main` as well. Otherwise release from
`main`.

## Pre-releases

Use a PEP 440 pre-release version (`X.Y.ZrcN`), tag it `vX.Y.ZrcN` and mark the
GitHub release as a pre-release.
