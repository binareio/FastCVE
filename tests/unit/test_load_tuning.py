from common.load_tuning import resolve_load_tuning, LoadTuning, LoadTuningError, DEFAULTS


class _Cfg:
    def __init__(self, v):
        self.v = v

    def get_param(self, name, default=None):
        return self.v.get(name, default)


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


@pytest.mark.parametrize("key", [
    "fetch.request.connect.timeout",
    "fetch.request.read.timeout",
    "fetch.request.retry.backoff",
])
@pytest.mark.parametrize("val", ["nan", "inf", "infinity"])
def test_non_finite_floats_are_rejected(key, val):
    with pytest.raises(LoadTuningError) as exc:
        resolve_load_tuning(_Cfg({key: val}))
    assert key in str(exc.value) and val in str(exc.value)


def test_evald_int_and_float_inputs_are_accepted():
    t = resolve_load_tuning(_Cfg({"load.max_workers": 2, "load.batch_size": 32.0,
                                  "fetch.request.connect.timeout": 5,
                                  "fetch.request.retry.backoff": 1.5}))
    assert t.max_workers == 2 and t.batch_size == 32
    assert t.connect_timeout == 5 and t.retry_backoff == 1.5


@pytest.mark.parametrize("key", ["load.max_workers", "fetch.request.retry.backoff"])
def test_bool_is_rejected(key):
    with pytest.raises(LoadTuningError):
        resolve_load_tuning(_Cfg({key: True}))


def test_resolved_tuning_is_frozen():
    import dataclasses
    t = resolve_load_tuning(_Cfg({}))
    with pytest.raises(dataclasses.FrozenInstanceError):
        t.max_workers = 99


def test_load_tuning_error_is_value_error():
    assert issubclass(LoadTuningError, ValueError)


def test_retry_backoff_zero_is_valid_inclusive_bound():
    assert resolve_load_tuning(_Cfg({"fetch.request.retry.backoff": 0})).retry_backoff == 0.0


def test_request_timeout_reflects_overrides():
    t = resolve_load_tuning(_Cfg({"fetch.request.connect.timeout": 5,
                                  "fetch.request.read.timeout": 90}))
    assert t.request_timeout == (5, 90)
