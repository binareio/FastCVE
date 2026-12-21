"""Collapse duplicate conflict-key rows before a batched upsert.

A batched ``INSERT ... ON CONFLICT (key) DO UPDATE`` is rejected by Postgres
(``CardinalityViolation``) when two proposed rows share the conflict key. The
``load`` command's upsert paths build their row lists from feeds that can repeat
a key within one fetch window, so they must collapse duplicates first.

Standard library only -- importable without the loader's heavy dependencies.
"""


def dedup_last(records, key):
    """Return ``records`` with rows sharing ``records[i][key]`` collapsed.

    The **last** occurrence of a key wins (matching ``DO UPDATE`` "last write
    wins"); surviving rows keep their **first-appearance** order. ``dedup_last``
    of an empty list is an empty list, and a list whose keys are already unique
    is returned unchanged.
    """
    return list({r[key]: r for r in records}.values())
