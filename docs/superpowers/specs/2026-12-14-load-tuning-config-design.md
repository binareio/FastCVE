# Design: Configurable `load`-command resource tuning

**Date:** 2026-12-14
**Status:** Proposed (awaiting approval)

## Intent / why
Running the `load` command on a resource-constrained host (low RAM/CPU, slow or
rate-limited network) currently offers no way to throttle its footprint — several
resource knobs are hard-coded in `src/load`. Make them tunable at deploy/run time
via **both** `config.ini` and environment variables, with **default behavior
unchanged** when nothing is set.

## Goals
- Expose these `load`-path knobs as config, overridable by env var **and** by `.ini`:
  - `max_workers` — DB-insert thread pool (`src/load:847`) → `[load]`
  - `BATCH_SIZE` — DB write/delete batch (`src/load:40`) → `[load]`
  - `BATCH_SIZE_EPSS` — EPSS DB write batch (`src/load:599`) → `[load]`
  - HTTP request timeout `(connect, read)` (`src/load:53`), split into two keys → `[fetch]`
  - HTTP retry: `total` + `backoff_factor` (`src/load:46`) → `[fetch]`
- Keep today's values as the defaults (identical behavior when unset).
- Invalid config **fails loudly** at `load` startup, before any fetch begins.

## Non-goals
- Schema-wait retry loop (`ensure_db_schema` `max_attempts`/`retry_delay`) — **dropped**.
  It is only used by the web app startup; `load`/`search` call `init_db_schema()`
  directly, so it is not on the `load` path.
- No change to `search`/web entry points' resource behavior.
- No new config framework — reuse the existing `configparser` + `get_param` + `${ENV}`
  mechanism (same pattern as `fetch.worker.timeout`).
- Retry `status_forcelist` (`[403, 503]`) and `allowed_methods` (`["GET"]`) stay
  hard-coded — they select *which* responses retry, not a resource dial. *(my call)*

## Anti-goals
- Silent fallback that hides a misconfigured value.
- Divergence from existing conventions (`fetch.worker.timeout`, `FCDB_DB_POOL_SIZE`).

## Constraints (from the code)
- `get_param` resolves `${ENV}` then `eval()`s the string; an **unset** `${ENV}`
  resolves to the empty string, *not* a default. → defaults must be baked so a value
  always resolves.
- `BATCH_SIZE`, `DEFAULT_FETCH_REQUEST_TIMEOUT`, and `http_retry_strategy` are
  **module-level** in `src/load` (built at import, before `ApplicationContext`
  exists). They must be resolved/constructed after the context is available.

## Approach (one sensible way)
Mirror the pattern already used by `DEFAULT_FETCH_WORKER_TIMEOUT` →
`fetch.worker.timeout`:
1. Add keys to `config.ini` that reference env vars (`${FCDB_...}`).
2. Bake defaults in `config/setenv.sh` with `${VAR:-default}` so a value always
   resolves and both override paths work. (Not added to `setenv_<env>.ini`, so
   precedence stays simple: external env var > baked default; `.ini` override = edit
   `config.ini`.)
3. In `src/load`, resolve + validate all values **once at startup**, build the
   `requests` timeout tuple and the `urllib3 Retry` object from config, and replace
   the module-level constants' uses.

**Rejected:** reading `os.environ` directly in code (fails the `.ini` requirement,
breaks convention); a typed settings framework like pydantic-settings
(over-engineered for 5 values, diverges from configparser).

## Config keys & env vars

`[fetch]` (HTTP/network — beside existing `request.pause.*`, `worker.timeout`):

| config key                      | env var                      | default |
|---------------------------------|------------------------------|---------|
| `request.connect.timeout`       | `FCDB_FETCH_CONNECT_TIMEOUT` | `10`    |
| `request.read.timeout`          | `FCDB_FETCH_READ_TIMEOUT`    | `60`    |
| `request.retry.total`           | `FCDB_FETCH_RETRY_TOTAL`     | `10`    |
| `request.retry.backoff`         | `FCDB_FETCH_RETRY_BACKOFF`   | `0.5`   |

`[load]` (new section — the loader's DB-write resource use):

| config key          | env var                     | default |
|---------------------|-----------------------------|---------|
| `max_workers`       | `FCDB_LOAD_MAX_WORKERS`     | `10`    |
| `batch_size`        | `FCDB_LOAD_BATCH_SIZE`      | `256`   |
| `batch_size_epss`   | `FCDB_LOAD_BATCH_SIZE_EPSS` | `5000`  |

`config.ini` values reference `${ENV}`; defaults baked in `setenv.sh`.

> **Note:** All seven keys are loader-scoped — consumed only by the `load` CLI. The web app shares the same `config.ini` but never reads them (web resource tuning is `FCDB_WEB_PARAMS` and `FCDB_DB_POOL_SIZE`/`_OVERFLOW`, which are out of scope here).

## Validation (fail-loud)
At `load` startup, resolve all seven values and validate:
- `max_workers`, `batch_size`, `batch_size_epss`: integer ≥ 1
- `connect.timeout`, `read.timeout`: number > 0
- `retry.total`: integer ≥ 0 (0 = no retries)
- `retry.backoff`: number ≥ 0

Any non-numeric or out-of-range value → raise with a message naming the key and the
bad value; `load` exits non-zero. Validation runs once, before fetching starts.

## Files touched
- `src/config/setenv/config.ini` — new `[load]` section + 4 keys under `[fetch]`
- `src/config/setenv.sh` — baked `${VAR:-default}` exports for the 7 env vars
- `src/load` — resolve+validate helper; build timeout tuple + Retry from config;
  replace module-constant uses
- `README.md` — document new keys/env vars in the Configuration section
- tests — see below

## What's left to the builder
- Exact mechanism for threading resolved values to call sites: a small resolved-config
  object passed into `fetch_data`/`fetch_data_feed`/`save_*` (**preferred**) vs. setting
  module globals in `main()`.
- Where the `Retry` and timeout objects are constructed (inside the fetch functions,
  where `appctx` is available).
- Tests: bad value fails loudly; env-var override takes effect; `.ini` override takes
  effect; defaults-unchanged behavior.

## Approaches considered
1. **Chosen:** `config.ini` + `get_param` + `${ENV}` interpolation with `setenv.sh`
   defaults. Matches the existing `fetch.worker.timeout` precedent; satisfies both the
   env-var and `.ini` requirements through one mechanism.
2. **Rejected:** read `os.environ` directly in `src/load`. Gives env vars but not clean
   `.ini` configurability, and diverges from how every other tunable in the repo works.
3. **Rejected:** introduce `pydantic-settings` / a typed settings object. Cleaner typing
   but a new dependency and pattern for only 5 values; inconsistent with the repo.
