# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `RELEASING.md` (release checklist) and `scripts/check_versions.sh`, which CI
  runs to keep `setup.py`, `__version__` and this changelog in agreement.

## [1.0.0] - 2026-12-01

First tagged release. Everything below is what the package ships as of this
version; earlier, untagged versions (0.1 to 0.7.1) were only ever installed from
`main`.

### Added
- Parsing of AMD SEV-SNP attestation reports, versions 2 to 5, including
  Turin (`sev-print`): FMC SPL in the TCB, 8-byte chip IDs, CPUID family and
  mitigation vectors.
- Full report verification (`sev-verify`, `verify_attestation_bytes`): built-in,
  pinned AMD root and intermediate certificates (ARK/ASK) for Milan, Genoa
  (incl. Bergamo/Siena) and Turin; only the per-chip VCEK and the CRL are
  fetched from the AMD KDS (`sev-fetch`). The report's CPUID family selects
  the KDS URLs and pins the ARK; the VCEK's issuer selects the chain.
- Turin support: `fmcSPL` sent to the KDS and the VCEK's FMC SPL extension
  compared with the report's TCB alongside the other SPLs; `turin` in the
  `-p` choices.
- Policy engine (`AttestationPolicy`): `exact_match`, `min_value`, `max_value`,
  `allow_list`, `deny_list`, booleans, nested fields (`reported_tcb.snp`,
  `policy.debug_allowed`, ...), top-level rule shorthand, and detailed
  per-field failure reporting.
- `sev-verify-tas`: trust decision for a running TEE Attestation Service
  instance. Requests the TAS-attestation report (`POST /attest/v0/report`),
  requires `REPORT_DATA = SHA-512("TAS-attest/v1" || nonce || SHA-256(TLS leaf))`
  so a TLS-terminating proxy is detected, verifies the chain and CRL, applies
  the policy (measurement, VMPL, debug always disabled, migration,
  `--min-tcb`, `--require-tcb-match`). Exit status 0 TRUSTED, 1 NOT TRUSTED,
  2 UNDETERMINED. Per-chip/TCB VCEK cache; hypervisor-supplied certificate
  tables (`parse_cert_table`) are used only after validation.
- Shared certificate cache directory for all commands:
  `$SEV_PYTOOLS_CERTS_DIR`, else `$XDG_CACHE_HOME/sev_pytools`, else
  `~/.cache/sev_pytools`.
- Structured logging with `-v`/`--quiet`/`--log-file` on every command.
- Test suite (pytest) with genuine Milan and Turin fixtures; GitHub Actions
  running tests and pre-commit.

### Changed
- `sev-fetch -d` and `sev-verify -c` default to the shared certificate cache
  (previously `.` and `./ca`).
- An expired CRL is reported as expired rather than as a revoked ASK.

### Known issues
- AMD VCEK certificates carry serial number 0, which `cryptography` currently
  accepts with a deprecation warning and intends to reject in a future
  release; pin `cryptography` below that release when it appears.
