def test_cvehist_dedup_no_cardinality_violation(cli_runner):
    """Run the in-container fixture against compose Postgres (needs Docker).

    cli_runner.runcommand is shell=False + regex-tokenized, and the fastcve
    container has no source mount, so copy the fixture in, then exec it.
    """
    cp = cli_runner.runcommand(
        "docker cp tests/fixtures/cvehist_dedup_check.py fastcve:/tmp/cvehist_dedup_check.py")
    assert cp.returncode == 0, cp.stdout
    run = cli_runner.runcommand("docker exec fastcve python /tmp/cvehist_dedup_check.py")
    assert run.returncode == 0, run.stdout
    assert "CVEHIST_DEDUP_OK" in run.stdout
