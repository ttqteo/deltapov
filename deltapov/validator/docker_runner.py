"""Sandbox runner — execute a candidate JS witness inside an isolated container.

Hardening:
- ``network_mode="none"`` — no internet
- ``mem_limit="256m"`` + ``pids_limit=64``; the container is force-removed after
  the run, so no state outlives it. A read-only rootfs and a tmpfs ``/tmp`` were
  both tried and rejected -- see the note above ``containers.create`` for why
- ``cap_drop=["ALL"]`` + ``security_opt=["no-new-privileges:true"]``
- bind mount ONLY a freshly created scratch dir holding the script; never
  the host home or dataset tree
- hard timeout via ``container.wait(timeout=...)``; on expiry, kill + remove

The runner does NOT decide success/failure — that is the strategy oracle's job.
It only reports objective execution facts (stdout, stderr, exit_code, duration,
timed_out).
"""
from __future__ import annotations

import shutil
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

try:
    import docker as _docker  # docker SDK
except ImportError:  # pragma: no cover — handled at runtime
    _docker = None

try:
    from requests.exceptions import ReadTimeout, ConnectionError as RequestsConnectionError
except ImportError:  # pragma: no cover
    ReadTimeout = TimeoutError  # type: ignore
    RequestsConnectionError = ConnectionError  # type: ignore

try:
    from urllib3.exceptions import ReadTimeoutError as Urllib3ReadTimeout
except ImportError:  # pragma: no cover
    Urllib3ReadTimeout = TimeoutError  # type: ignore

# Tuple of exception types we treat as "container ran past its budget" — both
# requests-level and urllib3-level timeouts can fire from docker SDK's HTTP
# client when the container blocks (long-running server, infinite loop).
_TIMEOUT_EXC = (ReadTimeout, Urllib3ReadTimeout, TimeoutError)


DEFAULT_IMAGE = "node:18-alpine"
# 10 s is enough for require() + setup + trigger() on every reproducible
# SecBench CWE class. Server-style PoVs (HTTP servers, listen-forever) hit
# this and surface as ``validation_timeout`` instead of dragging the batch.
DEFAULT_TIMEOUT_S = 10


class RunnerError(RuntimeError):
    """Raised on infrastructure failure (Docker daemon unreachable, image pull
    failure, etc). NOT raised on a non-zero exit from the witness script."""


@dataclass
class SandboxResult:
    stdout: str
    stderr: str
    exit_code: int
    duration_s: float
    timed_out: bool = False


class DockerRunner:
    def __init__(
        self,
        client=None,
        image: str = DEFAULT_IMAGE,
        timeout_seconds: int = DEFAULT_TIMEOUT_S,
    ):
        if client is None:
            if _docker is None:
                raise RunnerError("docker SDK not installed; pip install docker")
            client = _docker.from_env()
        self.client = client
        self.image = image
        self.timeout = timeout_seconds

    def run(
        self,
        script: str,
        package: Optional[str] = None,
        version: Optional[str] = None,
    ) -> SandboxResult:
        """Drop ``script`` into a tempdir, mount it into a hardened container,
        optionally ``npm install <package>@<version>`` first, run it, return
        the captured execution facts.

        Volume strategy: avoid host-volume mounts so this works under
        Docker-in-Docker (the dev container's ``/tmp/...`` path is invisible
        to the host daemon when sharing ``/var/run/docker.sock``). Instead we
        create the container, ``put_archive`` the script into it, then start.
        """
        scratch = Path(tempfile.mkdtemp(prefix="deltapov-sandbox-"))
        try:
            (scratch / "script.js").write_text(script, encoding="utf-8")

            command = self._build_command(package, version)
            # /tmp is the writable tmpfs; we drop the script there and run it
            # from there. /work is a virtual working_dir (no real mount).
            # Hardening notes:
            # - read_only=True conflicts with put_archive (daemon rejects
            #   archive injection on read-only rootfs).
            # - tmpfs on /tmp would be mounted at start, AFTER put_archive
            #   writes to the image's /tmp, so the file would be hidden by
            #   the overlay. We therefore use the rootfs writable /tmp.
            # - The container is auto-removed (`force=True` in cleanup), so
            #   any state lives only for the run; combined with cap_drop,
            #   no-new-privs, network=none, and mem/pids caps this gives
            #   adequate isolation for ephemeral PoV witnesses.
            container = self.client.containers.create(
                self.image,
                command=command,
                working_dir="/tmp",
                network_mode="none",
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
                mem_limit="256m",
                pids_limit=64,
            )
            self._copy_script_into(container, scratch / "script.js")
            container.start()

            timed_out = False
            exit_code = -1
            t0 = time.monotonic()
            try:
                wait_result = container.wait(timeout=self.timeout)
                exit_code = int(wait_result.get("StatusCode", -1))
            except _TIMEOUT_EXC:
                # Witness ran past the deadline — server-style PoVs or
                # infinite loops. Kill the container and report it as a
                # *verdict-level* timeout, NOT a pipeline error.
                timed_out = True
                try:
                    container.kill()
                except Exception:
                    pass
            except RequestsConnectionError as exc:
                # requests wraps urllib3 ReadTimeoutError as ConnectionError
                # when the docker daemon holds the /wait HTTP response past
                # the client's socket read budget. Treat the "Read timed out"
                # variant as a verdict-level timeout; genuine daemon-unreachable
                # ConnectionErrors fall through to infra.
                if "timed out" in str(exc).lower():
                    timed_out = True
                    try:
                        container.kill()
                    except Exception:
                        pass
                else:
                    self._safe_remove(container)
                    raise RunnerError(f"container.wait failed: {exc}") from exc
            except Exception as exc:
                # Anything else is infrastructure-level — propagate after cleanup
                self._safe_remove(container)
                raise RunnerError(f"container.wait failed: {exc}") from exc

            duration = time.monotonic() - t0
            stdout = self._safe_logs(container, stdout=True, stderr=False)
            stderr = self._safe_logs(container, stdout=False, stderr=True)
            self._safe_remove(container)

            return SandboxResult(
                stdout=stdout,
                stderr=stderr,
                exit_code=exit_code,
                duration_s=duration,
                timed_out=timed_out,
            )
        finally:
            shutil.rmtree(scratch, ignore_errors=True)

    def _build_command(
        self, package: Optional[str], version: Optional[str]
    ) -> list[str]:
        """Compose the shell command. If a package is requested, install it
        offline-style first (npm needs network unfortunately for a real install
        — see ``run`` policy: package=None for the default path; pre-bake
        packages into a derived image for batch runs)."""
        if package is None:
            return ["node", "/tmp/script.js"]
        spec = f"{package}@{version}" if version else package
        # Note: with network_mode="none" this `npm install` will fail. The
        # batch driver builds a per-package derived image with the
        # dep pre-installed; this command path is only used when the caller
        # explicitly opts out of network isolation (test/dev path).
        return [
            "sh",
            "-c",
            f"npm install --silent --no-audit --no-fund {spec} && node /tmp/script.js",
        ]

    def _copy_script_into(self, container, src: Path) -> None:
        """Inject the script into the container's writable /work tmpfs.

        We tar-stream the file because docker SDK's put_archive needs a tar
        bytes buffer. Since /work is a tmpfs declared above, the file lives
        only for the container's lifetime.
        """
        import io
        import tarfile

        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            data = src.read_bytes()
            info = tarfile.TarInfo(name="script.js")
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
        buf.seek(0)
        container.put_archive("/tmp", buf.read())

    def _safe_logs(self, container, *, stdout: bool, stderr: bool) -> str:
        try:
            data = container.logs(stdout=stdout, stderr=stderr)
        except Exception:
            return ""
        if isinstance(data, (bytes, bytearray)):
            return data.decode("utf-8", errors="replace")
        return str(data or "")

    def _safe_remove(self, container) -> None:
        try:
            container.remove(force=True)
        except Exception:
            pass
