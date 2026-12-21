import inspect
from pathlib import Path

from common.load_tuning import DEFAULTS, LoadTuning

LOAD_PATH = Path(__file__).resolve().parents[2] / "src" / "load"


def _import_loadmod():
    try:
        import importlib.util
        from importlib.machinery import SourceFileLoader
        loader = SourceFileLoader("loadmod", str(LOAD_PATH))
        spec = importlib.util.spec_from_loader("loadmod", loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        return mod
    except ImportError as exc:
        import pytest
        pytest.skip(f"app deps not importable on host: {exc}")


def test_tuning_defaults_at_import():
    mod = _import_loadmod()
    assert mod.TUNING == LoadTuning(**DEFAULTS)


def test_main_resolves_tuning():
    mod = _import_loadmod()
    assert "resolve_load_tuning" in inspect.getsource(mod.main)


def test_no_hardcoded_literals_remain():
    text = LOAD_PATH.read_text()
    for literal in ("max_workers=10", "BATCH_SIZE = 256", "BATCH_SIZE_EPSS = 5000", "DEFAULT_FETCH_REQUEST_TIMEOUT = (10, 60)"):
        assert literal not in text, f"stale literal: {literal}"


def test_dedup_wired_into_save_functions():
    text = LOAD_PATH.read_text()
    assert "from common.batch_dedup import dedup_last" in text
    assert 'dedup_last(db_records, "change_id")' in text
    assert 'dedup_last(db_records, "vuln_id")' in text
    assert 'dedup_last(db_records, "name")' in text
