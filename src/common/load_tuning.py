"""Resolve and validate the ``load`` command's resource-tuning knobs.

The ``load`` CLI exposes a handful of resource dials (DB-insert thread pool
size, DB write/delete batch sizes, HTTP timeouts and retry policy) that used to
be hard-coded module literals in ``src/load``.  This module turns any object
exposing ``get_param(name, default)`` -- i.e. the existing
``generic.Configuration`` -- into a validated, frozen :class:`LoadTuning`.

Semantics:

* A missing (``None``) or empty / whitespace-only value falls back to the
  canonical default.
* A present-but-invalid value (non-numeric, non-integral for integer fields,
  or out of range) raises :class:`LoadTuningError`, whose message names the
  offending config key and value so the ``load`` command can fail loudly at
  startup.

Standard library only -- no new third-party dependencies.
"""

import math
from dataclasses import dataclass
from typing import Tuple

# Canonical defaults -- these MUST equal the historical hard-coded values in
# ``src/load``.  Keyed by :class:`LoadTuning` field name so the dataclass can be
# built with ``LoadTuning(**DEFAULTS)``.
DEFAULTS = {
    "max_workers": 10,
    "batch_size": 256,
    "batch_size_epss": 5000,
    "connect_timeout": 10,
    "read_timeout": 60,
    "retry_total": 10,
    "retry_backoff": 0.5,
}


class LoadTuningError(ValueError):
    """Raised when a configured load-tuning value is invalid."""


@dataclass(frozen=True)
class LoadTuning:
    """Resolved, validated resource-tuning values for the ``load`` command."""

    max_workers: int
    batch_size: int
    batch_size_epss: int
    connect_timeout: float
    read_timeout: float
    retry_total: int
    retry_backoff: float

    @property
    def request_timeout(self) -> Tuple[float, float]:
        """The ``requests``-style ``(connect, read)`` timeout tuple."""
        return (self.connect_timeout, self.read_timeout)


def _is_blank(raw) -> bool:
    """True when ``raw`` means "unset": ``None`` or an empty/whitespace string."""
    if raw is None:
        return True
    return isinstance(raw, str) and raw.strip() == ""


def _coerce_int(key, raw) -> int:
    """Coerce ``raw`` to an ``int``, rejecting non-numeric/non-integral values."""
    # ``bool`` is a subclass of ``int`` but is never a meaningful knob value.
    if isinstance(raw, bool):
        raise LoadTuningError(f"{key}=<{raw}> is not a valid integer")
    if isinstance(raw, int):
        return raw
    if isinstance(raw, float):
        if not raw.is_integer():
            raise LoadTuningError(f"{key}=<{raw}> must be an integer")
        return int(raw)
    text = str(raw).strip()
    try:
        return int(text)
    except ValueError:
        pass
    try:
        number = float(text)
    except ValueError:
        raise LoadTuningError(f"{key}=<{raw}> is not a valid integer")
    if not number.is_integer():
        raise LoadTuningError(f"{key}=<{raw}> must be an integer")
    return int(number)


def _coerce_float(key, raw) -> float:
    """Coerce ``raw`` to a finite ``float``, rejecting non-numeric/NaN/Inf."""
    if isinstance(raw, bool):
        raise LoadTuningError(f"{key}=<{raw}> is not a valid number")
    if isinstance(raw, (int, float)):
        result = float(raw)
    else:
        try:
            result = float(str(raw).strip())
        except ValueError:
            raise LoadTuningError(f"{key}=<{raw}> is not a valid number")
    if not math.isfinite(result):
        raise LoadTuningError(f"{key}=<{raw}> is not a finite number")
    return result


def _resolve_int(config, key, default, *, minimum) -> int:
    raw = config.get_param(key, None)
    if _is_blank(raw):
        return default
    value = _coerce_int(key, raw)
    if value < minimum:
        raise LoadTuningError(
            f"{key}=<{raw}> is out of range (must be an integer >= {minimum})"
        )
    return value


def _resolve_float(config, key, default, *, minimum, inclusive) -> float:
    raw = config.get_param(key, None)
    if _is_blank(raw):
        return default
    value = _coerce_float(key, raw)
    if inclusive:
        if value < minimum:
            raise LoadTuningError(
                f"{key}=<{raw}> is out of range (must be a number >= {minimum})"
            )
    else:
        if value <= minimum:
            raise LoadTuningError(
                f"{key}=<{raw}> is out of range (must be a number > {minimum})"
            )
    return value


def resolve_load_tuning(config) -> LoadTuning:
    """Resolve the seven load-tuning knobs from ``config``.

    ``config`` is any object with ``get_param(name, default=None)`` (the
    existing ``generic.Configuration``).  Missing/empty values use the default;
    invalid values raise :class:`LoadTuningError` naming the key and value.
    """
    return LoadTuning(
        max_workers=_resolve_int(
            config, "load.max_workers", DEFAULTS["max_workers"], minimum=1
        ),
        batch_size=_resolve_int(
            config, "load.batch_size", DEFAULTS["batch_size"], minimum=1
        ),
        batch_size_epss=_resolve_int(
            config, "load.batch_size_epss", DEFAULTS["batch_size_epss"], minimum=1
        ),
        connect_timeout=_resolve_float(
            config,
            "fetch.request.connect.timeout",
            DEFAULTS["connect_timeout"],
            minimum=0,
            inclusive=False,
        ),
        read_timeout=_resolve_float(
            config,
            "fetch.request.read.timeout",
            DEFAULTS["read_timeout"],
            minimum=0,
            inclusive=False,
        ),
        retry_total=_resolve_int(
            config, "fetch.request.retry.total", DEFAULTS["retry_total"], minimum=0
        ),
        retry_backoff=_resolve_float(
            config,
            "fetch.request.retry.backoff",
            DEFAULTS["retry_backoff"],
            minimum=0,
            inclusive=True,
        ),
    )
