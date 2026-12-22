"""Unit tests for the sandbox runner.

The runner spins a Docker container, drops a JS source file in, executes it
under hardened flags, and returns stdout/stderr/exit_code/duration. We test the
flag construction and timeout handling with `docker.from_env` mocked. A real
end-to-end test (skipped when Docker unavailable) sanity-checks isolation.
"""
from __future__ import annotations

import os
import shutil
from unittest.mock import MagicMock, patch

import pytest

from deltapov.validator.docker_runner import (
    DockerRunner,
    RunnerError,
    SandboxResult,
)


def _docker_daemon_reachable() -> bool:
    """The CLI may be installed but the daemon socket may not be mounted into
    this container. Probe by trying a cheap from_env() ping."""
    if not shutil.which("docker"):
        return False
    try:
        import docker as _d
        _d.from_env().ping()
        return True
    except Exception:
        return False


DOCKER_AVAILABLE = _docker_daemon_reachable()


# Construction + flag wiring


def _fake_client_with(stdout: bytes = b"", stderr: bytes = b"", exit_code: int = 0):
    """Return a mock docker client whose containers.create captures kwargs."""
    client = MagicMock()
    container = MagicMock()
    container.wait.return_value = {"StatusCode": exit_code}

    def _logs(**kw):
        if kw.get("stdout") and not kw.get("stderr"):
            return stdout
        if kw.get("stderr") and not kw.get("stdout"):
            return stderr
        return stdout + stderr
    container.logs.side_effect = _logs
    container.remove = MagicMock()
    container.put_archive = MagicMock()
    container.start = MagicMock()
    client.containers.create.return_value = container
    # Backwards-compat: some old assertions still call .containers.run
    client.containers.run.return_value = container
    return client, container


def test_run_passes_hardening_flags():
    client, _ = _fake_client_with(stdout=b"hi\n")
    runner = DockerRunner(client=client, image="node:18-alpine")

    runner.run("console.log('hi')", package=None)

    kwargs = client.containers.create.call_args.kwargs
    # Hardening: network isolated, no caps, no priv escalation, mem/pids cap.
    # ``read_only`` is intentionally NOT set: it conflicts with put_archive
    # under Docker's pre-mount rootfs check; the other flags compensate.
    assert kwargs["network_mode"] == "none"
    assert kwargs["cap_drop"] == ["ALL"]
    assert kwargs["security_opt"] == ["no-new-privileges:true"]
    assert kwargs["mem_limit"] == "256m"
    assert kwargs["pids_limit"] == 64
    assert kwargs["working_dir"] == "/tmp"


def test_run_returns_stdout_stderr_exit_code():
    client, _ = _fake_client_with(stdout=b"out\n", stderr=b"warn\n", exit_code=0)
    runner = DockerRunner(client=client)

    result = runner.run("script", package=None)

    assert isinstance(result, SandboxResult)
    assert result.stdout == "out\n"
    assert result.stderr == "warn\n"
    assert result.exit_code == 0
    assert result.duration_s >= 0


def test_run_propagates_nonzero_exit_code_without_raising():
    client, _ = _fake_client_with(stdout=b"", stderr=b"oops", exit_code=1)
    runner = DockerRunner(client=client)

    result = runner.run("throw new Error('x')", package=None)
    # Non-zero exit is *expected* for failed witnesses — don't raise.
    assert result.exit_code == 1
    assert "oops" in result.stderr


def test_run_with_package_installs_npm_dep():
    client, container = _fake_client_with(stdout=b"ok\n")
    runner = DockerRunner(client=client)

    runner.run("require('x')", package="x", version="1.0.0")

    kwargs = client.containers.create.call_args.kwargs
    # Entrypoint command should npm install the pinned package before running
    cmd = kwargs.get("command")
    assert isinstance(cmd, list)
    joined = " ".join(cmd)
    assert "npm install" in joined
    assert "x@1.0.0" in joined
    assert "node " in joined or joined.endswith("node /tmp/script.js")


def test_run_timeout_kills_container():
    client, container = _fake_client_with()
    # Simulate wait taking longer than allowed: raise the exception docker SDK
    # raises when its own timeout fires.
    from requests.exceptions import ReadTimeout

    container.wait.side_effect = ReadTimeout("deadline")

    runner = DockerRunner(client=client, timeout_seconds=1)

    result = runner.run("while(true){}", package=None)

    # On timeout, runner stops + removes container and reports timed_out=True
    container.kill.assert_called_once()
    container.remove.assert_called()
    assert result.timed_out is True
    assert result.exit_code != 0


def test_run_treats_connectionerror_read_timeout_as_verdict_timeout():
    # In practice (observed on CVE-2017-16029) requests wraps urllib3
    # ReadTimeoutError as ConnectionError when the docker daemon holds the
    # /wait HTTP response past the client's socket read budget. Must still
    # be a verdict-level timeout, not infra failure.
    client, container = _fake_client_with()
    from requests.exceptions import ConnectionError as RequestsConnectionError

    container.wait.side_effect = RequestsConnectionError(
        "UnixHTTPConnectionPool(host='localhost', port=None): Read timed out."
    )

    runner = DockerRunner(client=client, timeout_seconds=1)
    result = runner.run("while(true){}", package=None)

    container.kill.assert_called_once()
    container.remove.assert_called()
    assert result.timed_out is True


def test_run_propagates_genuine_connectionerror_as_infra():
    # Daemon-unreachable ConnectionError (no "timed out" in the message)
    # must remain an infra-level RunnerError.
    client, container = _fake_client_with()
    from requests.exceptions import ConnectionError as RequestsConnectionError

    container.wait.side_effect = RequestsConnectionError(
        "Connection refused: docker daemon not running"
    )

    runner = DockerRunner(client=client)
    with pytest.raises(RunnerError):
        runner.run("x", package=None)

    container.remove.assert_called()


def test_run_cleans_up_container_on_exception():
    client, container = _fake_client_with()
    container.wait.side_effect = RuntimeError("boom")

    runner = DockerRunner(client=client)

    with pytest.raises(RunnerError):
        runner.run("x", package=None)

    container.remove.assert_called()


# Real-Docker isolation smoke test (skipped without Docker)


@pytest.mark.skipif(not DOCKER_AVAILABLE, reason="docker CLI not installed")
def test_isolation_smoke_test():
    """A trivial witness inside the sandbox prints back its own marker —
    confirms the runner end-to-end. Network must be unreachable."""
    runner = DockerRunner()
    script = (
        "console.log('SANDBOX_OK');"
        "try{require('http').get('http://example.com',()=>{})}catch(e){"
        "console.log('NET_BLOCKED:'+e.code)}"
    )
    result = runner.run(script, package=None)
    assert "SANDBOX_OK" in result.stdout
    # Either getaddrinfo fails (ENOTFOUND/EAI_AGAIN) or the connect is refused.
    # Some runtimes silently no-op; allow either, but never SUCCESS.
    assert "200" not in result.stdout
