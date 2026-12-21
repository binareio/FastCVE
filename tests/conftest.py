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

from tests.runners.cli_runner import CLIRunner, resolve_docker_cmd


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

    docker_cmd = resolve_docker_cmd()
    if docker_cmd is None:
        pytest.skip(
            "docker is not accessible without a password (non-interactive, or no cached "
            "sudo credential). Run sudo -v first, set FCDB_DOCKER=sudo docker, or join the "
            "docker group."
        )

    runner = CLIRunner(docker_cmd=docker_cmd)
    print("triggering: docker compose up -d")
    result = runner.runcommand("docker compose up -d")
    assert result.returncode == 0, result.stdout
    yield runner

    print("triggering: docker compose down")
    runner.runcommand("docker compose down")
