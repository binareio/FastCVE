import configparser
import os
import re

from common.load_tuning import DEFAULTS

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CONFIG_INI = os.path.join(_REPO_ROOT, "src", "config", "setenv", "config.ini")
SETENV_SH = os.path.join(_REPO_ROOT, "src", "config", "setenv.sh")

_SETENV_LINE = re.compile(r"^export (FCDB_\w+)=\$\{\1:-(.+)\}$")


_TUNING_PREFIXES = ("FCDB_LOAD_", "FCDB_FETCH_")


def parse_setenv_defaults(path):
    """Return the ${VAR:-default} exports for the load/fetch tuning knobs only.

    setenv.sh also exports unrelated ${VAR:-default} values (FCDB_HOME, log
    levels); those are not part of this drift check, so they are skipped.
    """
    defaults = {}
    with open(path) as fh:
        for line in fh:
            m = _SETENV_LINE.match(line.strip())
            if m and m.group(1).startswith(_TUNING_PREFIXES):
                defaults[m.group(1)] = m.group(2)
    return defaults


def test_config_ini_exposes_all_keys_via_env_refs():
    cp = configparser.RawConfigParser()
    cp.read(CONFIG_INI)
    assert cp["fetch"]["request.connect.timeout"] == "${FCDB_FETCH_CONNECT_TIMEOUT}"
    assert cp["fetch"]["request.read.timeout"] == "${FCDB_FETCH_READ_TIMEOUT}"
    assert cp["fetch"]["request.retry.total"] == "${FCDB_FETCH_RETRY_TOTAL}"
    assert cp["fetch"]["request.retry.backoff"] == "${FCDB_FETCH_RETRY_BACKOFF}"
    assert cp["load"]["max_workers"] == "${FCDB_LOAD_MAX_WORKERS}"
    assert cp["load"]["batch_size"] == "${FCDB_LOAD_BATCH_SIZE}"
    assert cp["load"]["batch_size_epss"] == "${FCDB_LOAD_BATCH_SIZE_EPSS}"


def test_setenv_defaults_match_python_defaults():
    env_defaults = parse_setenv_defaults(SETENV_SH)
    assert env_defaults == {
        "FCDB_LOAD_MAX_WORKERS": str(DEFAULTS["max_workers"]),
        "FCDB_LOAD_BATCH_SIZE": str(DEFAULTS["batch_size"]),
        "FCDB_LOAD_BATCH_SIZE_EPSS": str(DEFAULTS["batch_size_epss"]),
        "FCDB_FETCH_CONNECT_TIMEOUT": str(DEFAULTS["connect_timeout"]),
        "FCDB_FETCH_READ_TIMEOUT": str(DEFAULTS["read_timeout"]),
        "FCDB_FETCH_RETRY_TOTAL": str(DEFAULTS["retry_total"]),
        "FCDB_FETCH_RETRY_BACKOFF": str(DEFAULTS["retry_backoff"]),
    }
