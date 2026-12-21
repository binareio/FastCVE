"""Run INSIDE the fastcve container. Proves the cvehist de-dup prevents a
Postgres CardinalityViolation on a repeated change_id and that last-wins holds.
Prints the sentinel CVEHIST_DEDUP_OK on success; exits non-zero otherwise.
"""
from importlib.machinery import SourceFileLoader

loadmod = SourceFileLoader("loadmod", "/fastcve/load").load_module()
assert hasattr(loadmod, "dedup_last"), "stale image: /fastcve/load lacks the de-dup fix — rebuild (docker compose build fastcve)"
from db.tables import VulnHistory

CHANGE_ID = "DUP-0001"
payload = {
    "cveChanges": [
        {"change": {"cveChangeId": CHANGE_ID, "cveId": "CVE-2026-52910",
                    "eventName": "CVE Modified", "sourceIdentifier": "first",
                    "created": "2026-12-09T07:23:41.927"}},
        {"change": {"cveChangeId": CHANGE_ID, "cveId": "CVE-2026-52910",
                    "eventName": "CVE Modified", "sourceIdentifier": "second",
                    "created": "2026-12-09T07:23:41.927"}},
    ],
    "startIndex": 0, "totalResults": 2,
}

appctx = loadmod.generic.ApplicationContext()


def _purge():
    with appctx.db as session:
        session.query(VulnHistory).filter(VulnHistory.change_id == CHANGE_ID).delete()


_purge()
try:
    result = loadmod.save_cve_history_data(appctx, payload)
    # processed counts parsed rows (pre-dedup, for resume accounting): both records
    # are parsed, so processed == 2; exactly one survives the change_id de-dup below.
    assert result["processed"] == 2, f"processed={result['processed']!r}"
    with appctx.db as session:
        rows = session.query(VulnHistory).filter(VulnHistory.change_id == CHANGE_ID).all()
        assert len(rows) == 1, f"expected 1 row, got {len(rows)}"
        assert rows[0].source == "second", f"last-wins failed: source={rows[0].source!r}"
finally:
    _purge()

print("CVEHIST_DEDUP_OK")
