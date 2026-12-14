import pytest
import os
import sys

# Put the repo's ``src/`` directory on ``sys.path`` so unit tests can
# ``import common.load_tuning`` (and other ``src`` packages) when pytest runs
# from the repo root.
_SRC_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"
)
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from tests.runners.cli_runner import CLIRunner


def pytest_configure(config):
    config.addinivalue_line("markers", "smoketest: marker for smoke tests")
    config.addinivalue_line("markers", "cwesearch: marker for testing the CWE search only")
    config.addinivalue_line("markers", "cvesearch: marker for testing the CVE search only")
    config.addinivalue_line("markers", "cpesearch: marker for testing the CPE search only")


@pytest.fixture(scope="session")
def cli_runner():
    """Set up the CLI runner that would be used to trigger the tests.

    Yields:
        CLIRunner: The CLI runner.
    """

    os.environ["INP_ENV_NAME"] = "dev"
    os.environ["FCDB_HOME"] = os.getcwd()

    # make sure the docker with DB image is up and running
    runner = CLIRunner()
    print("triggering: docker compose up -d")
    result = runner.runcommand("docker compose up -d")
    assert result.returncode == 0
    yield runner

    print("triggering: docker compose down")
    runner.runcommand("docker compose down")

