# Load-command Resource Tuning Config — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the `load` command's five hard-coded resource knobs tunable via `config.ini` and environment variables, with defaults unchanged.

**Architecture:** A new stdlib-only module `common/load_tuning.py` resolves and validates the knobs from any object exposing `get_param(name, default)` (the existing `generic.Configuration`), returning a frozen `LoadTuning`. `config.ini` gains the keys (referencing `${FCDB_*}` env vars), `setenv.sh` bakes the defaults, and `src/load` resolves once at startup (fail-loud) and reads every value through the resolved `TUNING` object instead of module literals.

**Tech Stack:** Python 3.11, `configparser`-based `generic.Configuration` (+ `${ENV}` interpolation + `eval`), `requests`/`urllib3.Retry`, `concurrent.futures.ThreadPoolExecutor`, pytest.

**Spec:** `docs/superpowers/specs/2026-12-14-load-tuning-config-design.md`

## Global Constraints

- Python 3.11; no new third-party dependencies — reuse `configparser` + `get_param` + `${ENV}` (same mechanism as `fetch.worker.timeout`).
- Defaults MUST equal today's hard-coded values exactly: `max_workers=10`, `batch_size=256`, `batch_size_epss=5000`, connect timeout `10`, read timeout `60`, retry total `10`, retry backoff `0.5`.
- Env var prefix `FCDB_`; `[fetch]` keys dotted (match `request.pause.*`), `[load]` keys underscored (match the Python attr names).
- Invalid configured values fail loudly at `load` startup (before any fetch/DB work beyond context init); missing/empty values fall back to the default.
- Retry `status_forcelist=[403, 503]` and `allowed_methods=["GET"]` stay hard-coded (not resource dials).
- All seven keys are loader-scoped; the web app must keep working unchanged (it shares `config.ini` but never reads them).

## Review Focus

- **Empty/unset value** (`${FCDB_...}` resolves to `''` when the env var is unset and `setenv.sh` hasn't run) must be treated as "use default", not a crash or a fail-loud → Task 1 test.
- **Non-numeric / non-integral value** (`max_workers=abc`, `batch_size=10.5`) must fail loudly naming the key → Task 1 test.
- **Out-of-range value** (`max_workers=0`, `batch_size=-1`, `connect_timeout=0`) must fail loudly; `retry_total=0` is valid → Task 1 test.
- **`setenv.sh` defaults drifting from the Python `DEFAULTS`** (two default sources) → Task 2 cross-file consistency test.
- **A legitimate override propagating env → config.ini → resolved value** → Task 2 structural test (keys reference the right env vars) + Task 3 wiring test.

## Prerequisites (done before execution)

The Docker build was broken because `docker-compose.yml` built via `Dockerfile.patched`, which still ran the now-deleted `patch.sh` (removed in `7e8f05d`). **Fixed before this plan:** `Dockerfile.patched` was deleted and `docker-compose.yml` now builds via the plain `Dockerfile` (consistent with CI's `docker build .`). The model patches are permanent in `src/common/models/*.py`, which the plain `Dockerfile` copies in via `COPY ./src`, so no patch step is needed. Container-based end-to-end verification is therefore unblocked for anyone with Docker access.

---

### Task 1: `load_tuning` resolver + validation

**Files:**
- Create: `src/common/load_tuning.py`
- Modify: `tests/conftest.py` (put `src/` on `sys.path` so `common.load_tuning` imports in unit tests)
- Test: `tests/unit/test_load_tuning.py`

**Interfaces:**
- Consumes: nothing (stdlib only). `config` is any object with `get_param(name: str, default=None)`.
- Produces:
  - `DEFAULTS: dict` — the 7 canonical defaults, keyed by field name (`max_workers`, `batch_size`, `batch_size_epss`, `connect_timeout`, `read_timeout`, `retry_total`, `retry_backoff`).
  - `class LoadTuningError(ValueError)`.
  - `@dataclass(frozen=True) class LoadTuning` — fields: `max_workers:int`, `batch_size:int`, `batch_size_epss:int`, `connect_timeout:float`, `read_timeout:float`, `retry_total:int`, `retry_backoff:float`; `@property request_timeout -> tuple` returning `(connect_timeout, read_timeout)`; classmethod/constructor usable as `LoadTuning(**DEFAULTS)`.
  - `resolve_load_tuning(config) -> LoadTuning`. Reads the 7 config keys (`load.max_workers`, `load.batch_size`, `load.batch_size_epss`, `fetch.request.connect.timeout`, `fetch.request.read.timeout`, `fetch.request.retry.total`, `fetch.request.retry.backoff`) via `config.get_param(key, None)`. `None` or empty/whitespace string → the default. Otherwise coerce (int fields reject non-integral values; float fields accept any number) and bounds-check: `max_workers`/`batch_size`/`batch_size_epss` ≥ 1, `connect_timeout`/`read_timeout` > 0, `retry_total` ≥ 0, `retry_backoff` ≥ 0. Any non-numeric, non-integral, or out-of-range value raises `LoadTuningError` whose message names the config key and the offending value.

- [ ] **Step 1: Put `src/` on the path for unit tests**

In `tests/conftest.py`, insert the repo's `src/` directory at the front of `sys.path` (absolute path derived from `__file__`) so `import common.load_tuning` works when pytest runs from the repo root. Leave the existing `cli_runner` fixture untouched.

- [ ] **Step 2: Write the failing tests**

In `tests/unit/test_load_tuning.py`, using a stub config `class _Cfg: def __init__(self, v): self.v=v; def get_param(self, name, default=None): return self.v.get(name, default)`:

```python
def test_defaults_when_all_missing():
    t = resolve_load_tuning(_Cfg({}))
    assert (t.max_workers, t.batch_size, t.batch_size_epss) == (10, 256, 5000)
    assert t.request_timeout == (10, 60)
    assert (t.retry_total, t.retry_backoff) == (10, 0.5)

def test_empty_string_is_treated_as_default():
    t = resolve_load_tuning(_Cfg({"load.max_workers": "", "fetch.request.read.timeout": "  "}))
    assert t.max_workers == 10 and t.read_timeout == 60

def test_valid_overrides_are_applied():
    t = resolve_load_tuning(_Cfg({"load.max_workers": "2", "load.batch_size": "32",
                                  "fetch.request.connect.timeout": "5", "fetch.request.retry.backoff": "1.5"}))
    assert t.max_workers == 2 and t.batch_size == 32
    assert t.connect_timeout == 5 and t.retry_backoff == 1.5

def test_retry_total_zero_is_valid():
    assert resolve_load_tuning(_Cfg({"fetch.request.retry.total": "0"})).retry_total == 0

import pytest
@pytest.mark.parametrize("key,val", [
    ("load.max_workers", "0"), ("load.batch_size", "-1"), ("load.batch_size_epss", "0"),
    ("fetch.request.connect.timeout", "0"), ("fetch.request.read.timeout", "-3"),
    ("fetch.request.retry.total", "-1"), ("fetch.request.retry.backoff", "-0.1"),
    ("load.max_workers", "abc"), ("load.batch_size", "10.5"),
])
def test_invalid_values_fail_loudly(key, val):
    with pytest.raises(LoadTuningError) as exc:
        resolve_load_tuning(_Cfg({key: val}))
    assert key in str(exc.value) and val in str(exc.value)
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `python -m pytest tests/unit/test_load_tuning.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'common.load_tuning'`.

- [ ] **Step 4: Implement `src/common/load_tuning.py`**

Write `DEFAULTS`, `LoadTuningError`, the `LoadTuning` dataclass (with `request_timeout`), and `resolve_load_tuning` per the Interfaces block. Keep imports to the standard library (`dataclasses`, `typing`). A small internal helper per field does: fetch raw → empty/None short-circuits to default → coerce → bounds-check → raise `LoadTuningError(f"{key}=<{raw}> ...")` on failure.

- [ ] **Step 5: Run tests to verify they pass**

Run: `python -m pytest tests/unit/test_load_tuning.py -v`
Expected: PASS (all cases, including the 9 parametrized failures).

- [ ] **Step 6: Commit**

```bash
git add src/common/load_tuning.py tests/unit/test_load_tuning.py tests/conftest.py
git commit -m "feat(load): add resolver for load-command resource tuning config"
```

---

### Task 2: config.ini keys + setenv.sh defaults

**Files:**
- Modify: `src/config/setenv/config.ini` (add 4 keys to `[fetch]`, add new `[load]` section)
- Modify: `src/config/setenv.sh` (export the 7 `${VAR:-default}` env vars)
- Test: `tests/unit/test_load_config_files.py`

**Interfaces:**
- Consumes: `common.load_tuning.DEFAULTS` (for the drift check).
- Produces: config keys `fetch.request.connect.timeout`, `fetch.request.read.timeout`, `fetch.request.retry.total`, `fetch.request.retry.backoff`, `load.max_workers`, `load.batch_size`, `load.batch_size_epss`; env vars `FCDB_FETCH_CONNECT_TIMEOUT`, `FCDB_FETCH_READ_TIMEOUT`, `FCDB_FETCH_RETRY_TOTAL`, `FCDB_FETCH_RETRY_BACKOFF`, `FCDB_LOAD_MAX_WORKERS`, `FCDB_LOAD_BATCH_SIZE`, `FCDB_LOAD_BATCH_SIZE_EPSS`.

- [ ] **Step 1: Write the failing tests**

In `tests/unit/test_load_config_files.py` (stdlib only — `configparser`, `re`, path from `__file__`):

```python
def test_config_ini_exposes_all_keys_via_env_refs():
    cp = configparser.RawConfigParser(); cp.read(CONFIG_INI)
    assert cp["fetch"]["request.connect.timeout"] == "${FCDB_FETCH_CONNECT_TIMEOUT}"
    assert cp["fetch"]["request.read.timeout"]    == "${FCDB_FETCH_READ_TIMEOUT}"
    assert cp["fetch"]["request.retry.total"]     == "${FCDB_FETCH_RETRY_TOTAL}"
    assert cp["fetch"]["request.retry.backoff"]   == "${FCDB_FETCH_RETRY_BACKOFF}"
    assert cp["load"]["max_workers"]              == "${FCDB_LOAD_MAX_WORKERS}"
    assert cp["load"]["batch_size"]               == "${FCDB_LOAD_BATCH_SIZE}"
    assert cp["load"]["batch_size_epss"]          == "${FCDB_LOAD_BATCH_SIZE_EPSS}"

def test_setenv_defaults_match_python_defaults():
    # parse `export FCDB_X=${FCDB_X:-N}` lines from setenv.sh
    env_defaults = parse_setenv_defaults(SETENV_SH)   # -> {"FCDB_LOAD_MAX_WORKERS": "10", ...}
    assert env_defaults == {
        "FCDB_LOAD_MAX_WORKERS": str(DEFAULTS["max_workers"]),
        "FCDB_LOAD_BATCH_SIZE": str(DEFAULTS["batch_size"]),
        "FCDB_LOAD_BATCH_SIZE_EPSS": str(DEFAULTS["batch_size_epss"]),
        "FCDB_FETCH_CONNECT_TIMEOUT": str(DEFAULTS["connect_timeout"]),
        "FCDB_FETCH_READ_TIMEOUT": str(DEFAULTS["read_timeout"]),
        "FCDB_FETCH_RETRY_TOTAL": str(DEFAULTS["retry_total"]),
        "FCDB_FETCH_RETRY_BACKOFF": str(DEFAULTS["retry_backoff"]),
    }
```

`parse_setenv_defaults` is a small regex helper in the test: match `^export (FCDB_\w+)=\$\{\1:-(.+)\}$`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/unit/test_load_config_files.py -v`
Expected: FAIL — `KeyError: 'load'` / missing keys.

- [ ] **Step 3: Edit `config.ini`**

Add to the existing `[fetch]` section (near `worker.timeout`): `request.connect.timeout = ${FCDB_FETCH_CONNECT_TIMEOUT}`, `request.read.timeout = ${FCDB_FETCH_READ_TIMEOUT}`, `request.retry.total = ${FCDB_FETCH_RETRY_TOTAL}`, `request.retry.backoff = ${FCDB_FETCH_RETRY_BACKOFF}`. Add a new section at end:
```
[load]
max_workers = ${FCDB_LOAD_MAX_WORKERS}
batch_size = ${FCDB_LOAD_BATCH_SIZE}
batch_size_epss = ${FCDB_LOAD_BATCH_SIZE_EPSS}
```

- [ ] **Step 4: Edit `setenv.sh`**

After the per-env `setenv_${INP_ENV_NAME}.ini` sourcing block (so an externally-set env var or a future per-env override wins), before the final `env`, add the 7 exports in `${VAR:-default}` form with the values from Global Constraints (e.g. `export FCDB_LOAD_MAX_WORKERS=${FCDB_LOAD_MAX_WORKERS:-10}`; backoff is `0.5`).

- [ ] **Step 5: Run tests to verify they pass**

Run: `python -m pytest tests/unit/test_load_config_files.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add src/config/setenv/config.ini src/config/setenv.sh tests/unit/test_load_config_files.py
git commit -m "feat(load): expose load/fetch tuning in config.ini and setenv.sh"
```

---

### Task 3: wire resolved tuning into `src/load`

**Files:**
- Modify: `src/load` (remove module literals, resolve once in `main()`, read every knob from `TUNING`)
- Test: `tests/unit/test_load_wiring.py`

**Interfaces:**
- Consumes: `from common.load_tuning import resolve_load_tuning, LoadTuning, LoadTuningError, DEFAULTS`.
- Produces: module global `TUNING: LoadTuning` (initialized to `LoadTuning(**DEFAULTS)` at import, reassigned in `main()`).

Substitutions (each a mechanical edit — current → new):
| Current (line ~) | New |
|---|---|
| `BATCH_SIZE = 256` (40) | removed; uses become `TUNING.batch_size` |
| `http_retry_strategy = Retry(...)` (46) | removed; built where used from `TUNING.retry_total`/`TUNING.retry_backoff` (keep `status_forcelist=[403,503]`, `allowed_methods=["GET"]`) |
| `DEFAULT_FETCH_REQUEST_TIMEOUT = (10, 60)` (53) | removed; uses become `TUNING.request_timeout` |
| local `BATCH_SIZE_EPSS = 5000` (599) | removed; uses become `TUNING.batch_size_epss` |
| `ThreadPoolExecutor(max_workers=10)` (847) | `ThreadPoolExecutor(max_workers=TUNING.max_workers)` |
| every `BATCH_SIZE` use (202,205,243,288,331,554,561,576,583,658,708) | `TUNING.batch_size` |
| every `DEFAULT_FETCH_REQUEST_TIMEOUT` use (392,419,422,880) | `TUNING.request_timeout` |
| every `http_retry_strategy` use (391,815) | a locally built `Retry` from `TUNING` (small `_build_retry(TUNING)` helper) |

In `main()`, after `args = parser.parse_args()` and before `init_db_schema()`, resolve and fail loud:
```python
global TUNING
try:
    TUNING = resolve_load_tuning(appctx.config)
except LoadTuningError as exc:
    print(str(exc), file=sys.stderr)
    raise SystemExit(2)
```

- [ ] **Step 1: Write the failing test**

In `tests/unit/test_load_wiring.py`, import the extension-less `src/load` via `importlib.util` + `SourceFileLoader('loadmod', <src/load>)`, guarded so a missing app dependency skips rather than errors:

```python
def _import_loadmod():
    try:
        import importlib.util
        from importlib.machinery import SourceFileLoader
        loader = SourceFileLoader("loadmod", str(LOAD_PATH))
        spec = importlib.util.spec_from_loader("loadmod", loader)
        mod = importlib.util.module_from_spec(spec); loader.exec_module(mod)
        return mod
    except ImportError as exc:
        import pytest; pytest.skip(f"app deps not importable on host: {exc}")

def test_tuning_defaults_at_import():
    mod = _import_loadmod()
    assert mod.TUNING == LoadTuning(**DEFAULTS)

def test_main_resolves_tuning():
    import inspect
    mod = _import_loadmod()
    assert "resolve_load_tuning" in inspect.getsource(mod.main)

def test_no_hardcoded_literals_remain():
    text = LOAD_PATH.read_text()
    for literal in ("max_workers=10", "BATCH_SIZE = 256", "BATCH_SIZE_EPSS = 5000", "DEFAULT_FETCH_REQUEST_TIMEOUT = (10, 60)"):
        assert literal not in text, f"stale literal: {literal}"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/unit/test_load_wiring.py -v`
Expected: FAIL — `AttributeError: module 'loadmod' has no attribute 'TUNING'` (and the literal assertions fail).

- [ ] **Step 3: Apply the substitutions in `src/load`**

Add the import and `TUNING = LoadTuning(**DEFAULTS)` near the top; add `_build_retry(tuning)` helper; apply every row of the substitution table; add the resolve-and-fail-loud block in `main()`. Leave `DEFAULT_FETCH_WORKER_TIMEOUT`/`fetch.worker.timeout` as-is (already configurable, out of scope).

- [ ] **Step 4: Run test to verify it passes**

Run: `python -m pytest tests/unit/test_load_wiring.py -v`
Expected: PASS (or SKIP for the two import-based tests if host lacks app deps; the literal test still PASSES).

- [ ] **Step 5: Full unit-suite sanity**

Run: `python -m pytest tests/unit/test_load_tuning.py tests/unit/test_load_config_files.py tests/unit/test_load_wiring.py -v`
Expected: all PASS/SKIP, no failures.

- [ ] **Step 6: Commit**

```bash
git add src/load tests/unit/test_load_wiring.py
git commit -m "feat(load): read resource knobs from config instead of hard-coded literals"
```

---

### Task 4: document the new configuration

**Files:**
- Modify: `README.md` (Configuration section)

- [ ] **Step 1: Add documentation**

In the README "Configuration" area, add a short subsection: a table of the 7 config keys with their `[section]`, env var, default, and one-line meaning; a note that they tune the `load` command's footprint (memory via batch sizes, CPU/concurrency via `max_workers`, network patience via the timeouts/retries); and a one-line example of overriding via `docker run -e FCDB_LOAD_MAX_WORKERS=2 ...`. State plainly that these are loader-scoped and unused by the web app.

- [ ] **Step 2: Verify all env var names are documented**

Run: `for v in FCDB_LOAD_MAX_WORKERS FCDB_LOAD_BATCH_SIZE FCDB_LOAD_BATCH_SIZE_EPSS FCDB_FETCH_CONNECT_TIMEOUT FCDB_FETCH_READ_TIMEOUT FCDB_FETCH_RETRY_TOTAL FCDB_FETCH_RETRY_BACKOFF; do grep -q "$v" README.md || echo "MISSING $v"; done`
Expected: no output.

- [ ] **Step 3: Commit**

```bash
git add README.md
git commit -m "docs: document load-command resource tuning config"
```

---

## Notes for the implementer

- `generic.Configuration.get_param` already `eval()`s values, so a config string like `"256"` arrives as `int` and `"0.5"` as `float`; the resolver must accept int/float as well as str. This is pre-existing behavior, not something to change.
- End-to-end container verification (e.g. `docker exec -e FCDB_LOAD_MAX_WORKERS=0 fastcve load -d cwe` failing loudly before any fetch) is the most faithful check and is now possible (the build is fixed); run it manually where Docker access is available.
