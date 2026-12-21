from common.batch_dedup import dedup_last


def test_collapses_duplicate_keys_last_wins():
    records = [
        {"change_id": "DUP", "source": "first"},
        {"change_id": "DUP", "source": "second"},
    ]
    result = dedup_last(records, "change_id")
    assert len(result) == 1
    assert result[0]["source"] == "second"


def test_preserves_first_appearance_order():
    records = [
        {"k": "a", "n": 1},
        {"k": "b", "n": 2},
        {"k": "a", "n": 3},
        {"k": "c", "n": 4},
    ]
    result = dedup_last(records, "k")
    assert [r["k"] for r in result] == ["a", "b", "c"]
    assert result[0]["n"] == 3  # "a" keeps the last occurrence


def test_empty_input_returns_empty():
    assert dedup_last([], "change_id") == []


def test_no_duplicates_is_identity_order_and_values():
    records = [{"k": "a"}, {"k": "b"}, {"k": "c"}]
    assert dedup_last(records, "k") == records


def test_all_three_keys():
    for key in ("change_id", "vuln_id", "name"):
        records = [{key: "x", "v": 1}, {key: "x", "v": 2}]
        out = dedup_last(records, key)
        assert len(out) == 1 and out[0]["v"] == 2


def test_none_key_collapses():
    records = [{"name": None, "v": 1}, {"name": None, "v": 2}]
    out = dedup_last(records, "name")
    assert len(out) == 1 and out[0]["v"] == 2
