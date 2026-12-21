import os
import sys
from subprocess import run, PIPE, STDOUT
from re import compile


def resolve_docker_cmd():
    """Return the docker invocation tokens for this host, or None to skip.

    Order: FCDB_DOCKER override -> plain docker -> sudo docker via cached
    sudo -n -> if interactive, prime sudo -v once then retry -> else None.
    """
    override = os.environ.get("FCDB_DOCKER")
    if override:
        return override.split()

    def _ok(cmd):
        return run(cmd, stdout=PIPE, stderr=STDOUT).returncode == 0

    if _ok(["docker", "info"]):
        return ["docker"]
    if _ok(["sudo", "-n", "docker", "info"]):
        return ["sudo", "docker"]
    if sys.stdin.isatty():
        if run(["sudo", "-v"]).returncode == 0 and _ok(["sudo", "-n", "docker", "info"]):
            return ["sudo", "docker"]
    return None


class CLIRunner(object):

    def __init__(self, docker_cmd=None):
        self.docker_cmd = list(docker_cmd) if docker_cmd else ["docker"]
        self.runner = None
        self.cmd = None
        # regexp to split a string by the spaces but avoid splitting strings enclosed in a double or single quotes
        self.split_regex = compile(r'(?:[\"\'].*?[\"\']|\S)+')

    def _build_args(self, cmd):
        cmd_items = list(map(lambda x: x.strip('["\']'), self.split_regex.findall(cmd)))
        if cmd_items and cmd_items[0] == "docker":
            cmd_items = list(self.docker_cmd) + cmd_items[1:]
        return cmd_items

    def runcommand(self, cmd):
        self.cmd = cmd
        cmd_items = self._build_args(cmd)
        self.runner = run(cmd_items, stdout=PIPE, stderr=STDOUT, universal_newlines=True, shell=False)

        return self.runner
