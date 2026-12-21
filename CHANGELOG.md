# Changelog

All notable changes to **Swift-CVE** are documented here. Swift-CVE is an independently
maintained hard-fork of [binareio/FastCVE](https://github.com/binareio/FastCVE) (final
upstream release v1.4.0, assumed unmaintained), maintained by Binary-Raven. Versioning
follows [Semantic Versioning](https://semver.org/).

## [2.0.1] - 2026-12-21

### Fixed
- De-duplicate batched upsert records by their conflict key before
  `INSERT … ON CONFLICT (key) DO UPDATE` in the `load` command
  (`cvehist`/`change_id`, `cve`/`vuln_id`, `cpe`/`name`). The NVD `/cvehistory`
  feed can repeat a `cveChangeId` within one batch, which Postgres rejects with a
  `CardinalityViolation`; this previously aborted the entire `load` run before any
  dataset loaded. Collapsing duplicates (last value wins) also hardens the
  identical `cve` / `cpe` upsert paths against the same latent failure. The
  resumable-fetch checkpoint is unaffected — the per-page `processed` count it
  relies on stays the pre-de-duplication parsed count.

## [2.0.0] - 2026-12-15

First release of Swift-CVE, hard-forked from binareio/FastCVE v1.4.0 (commit `218e5f4`).
The major version marks the change of name and independent maintenance; it does not imply
a breaking API change.

### Changed
- Rebranded to **Swift-CVE** under independent (Binary-Raven) maintenance. Internal
  identifiers are deliberately **retained from upstream** for compatibility: the `fastcve`
  CLI command, the `FCDB_*` environment variables, the `fastcve` / `fastcve-db` containers,
  and the `vuln_db` database are unchanged.
- Pydantic models now **ignore** unknown/extraneous fields (`Config.extra = ignore`) instead
  of rejecting them, so additive changes in upstream data sources no longer break a load.

### Added
- **Configurable `load` resource tuning** (previously hard-coded literals): `max_workers`,
  `batch_size`, `batch_size_epss`, the HTTP connect/read timeouts, and the HTTP retry
  total/backoff. Set them via the `[load]` / `[fetch]` sections of `config.ini` or the
  `FCDB_LOAD_*` / `FCDB_FETCH_*` environment variables; values are validated at startup and
  invalid values fail loudly. See the "Load command resource tuning" section of the README.
- `.dockerignore` to trim the Docker build context.

### Upstream baseline
- Forked from [binareio/FastCVE](https://github.com/binareio/FastCVE) at **v1.4.0**
  (commit `218e5f4`), BSD 3-Clause License. Original work © Binare Oy.
