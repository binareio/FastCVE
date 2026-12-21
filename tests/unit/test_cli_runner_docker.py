from tests.runners.cli_runner import CLIRunner, resolve_docker_cmd


def test_build_args_prepends_sudo_prefix_to_docker():
    r = CLIRunner(docker_cmd=["sudo", "docker"])
    assert r._build_args("docker compose up -d") == ["sudo", "docker", "compose", "up", "-d"]


def test_build_args_default_is_plain_docker():
    assert CLIRunner()._build_args("docker compose up -d") == ["docker", "compose", "up", "-d"]


def test_build_args_leaves_non_docker_command_unchanged():
    r = CLIRunner(docker_cmd=["sudo", "docker"])
    assert r._build_args("pytest -q tests") == ["pytest", "-q", "tests"]


def test_build_args_preserves_quoted_segment():
    r = CLIRunner(docker_cmd=["sudo", "docker"])
    out = r._build_args("docker exec fastcve search --keyword 'D-Link.*Dir-412'")
    assert out[:3] == ["sudo", "docker", "exec"]
    assert out[-1] == "D-Link.*Dir-412"


def test_resolve_docker_cmd_env_override_sudo(monkeypatch):
    monkeypatch.setenv("FCDB_DOCKER", "sudo docker")
    assert resolve_docker_cmd() == ["sudo", "docker"]


def test_resolve_docker_cmd_env_override_plain(monkeypatch):
    monkeypatch.setenv("FCDB_DOCKER", "docker")
    assert resolve_docker_cmd() == ["docker"]
