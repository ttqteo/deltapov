"""Subprocess wrapper around the Joern CLI.

Joern is a Scala/JVM tool for Code Property Graph (CPG) analysis. We invoke it
as a subprocess for two operations needed by DTE:

- ``parse``: build a CPG binary from JS source (``joern-parse <src> --output <bin>``)
- ``query``: run a Scala script against an existing CPG (``joern --script -``)

Higher layers (path_diff, taint_signature) compose these to extract source-to-sink
paths before/after the patch.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path


class JoernError(RuntimeError):
    """Raised when a Joern subprocess exits non-zero or output cannot be parsed."""


class JoernCLI:
    def __init__(
        self,
        joern_bin: str = "joern",
        joern_parse_bin: str = "joern-parse",
        timeout_seconds: int | None = None,
    ):
        self.joern = joern_bin
        self.joern_parse = joern_parse_bin
        if timeout_seconds is None:
            env_to = os.environ.get("DELTAPOV_JOERN_TIMEOUT")
            # 30 minutes, because building the code property graph of a large
            # package is slow (lodash, 539 KB, takes about 10-15 min).
            # Override with the DELTAPOV_JOERN_TIMEOUT env var.
            timeout_seconds = int(env_to) if env_to else 1800
        self.timeout = timeout_seconds

    def is_available(self) -> bool:
        return shutil.which(self.joern) is not None and shutil.which(self.joern_parse) is not None

    @staticmethod
    def _scrub_stray_workspace(*roots: Path) -> None:
        """Joern v4 occasionally drops ``_cpg_*.bin*`` project dirs into the
        process initial cwd despite our ``cwd=`` override. Sweep them after
        each invocation so ``deltapov/workspace/`` stays clean.

        Default keeps stray CPGs around for post-mortem debugging
        (sigma_count=0, unexpected Δ, ...). Set
        ``DELTAPOV_SCRUB_JOERN_CPG=1`` to wipe them after each call,
        e.g. on long batch runs where disk usage matters.
        """
        if not os.environ.get("DELTAPOV_SCRUB_JOERN_CPG"):
            return
        import shutil
        for root in roots:
            try:
                if not root or not Path(root).is_dir():
                    continue
                for child in Path(root).iterdir():
                    if child.is_dir() and child.name.startswith("_cpg_"):
                        shutil.rmtree(child, ignore_errors=True)
            except OSError:
                pass

    @staticmethod
    def _jvm_env() -> dict[str, str]:
        """Compose ``JAVA_OPTS`` for Joern subprocesses.

        Bumps JVM heap to 8 GiB (vs Joern's default ~2-4 GiB) so large
        CPGs — lodash 539 KB / 17k LOC produces a deep DDG — don't spill
        to overflowdb disk. Empirically 2-3× speedup on the
        ``reachableByFlows`` query when heap stays in-memory.

        Overridable via ``DELTAPOV_JOERN_HEAP`` env var (e.g. ``4g`` on
        constrained machines).
        """
        env = dict(os.environ)
        heap = env.get("DELTAPOV_JOERN_HEAP", "8g")
        existing = env.get("JAVA_OPTS", "")
        env["JAVA_OPTS"] = f"-Xmx{heap} -Xms1g {existing}".strip()
        return env

    @staticmethod
    def _cpg_is_fresh(source: Path, output: Path) -> bool:
        """Cache validity check: CPG newer than all source files under ``source``.

        Uses mtime comparison — adequate for the deltapov workflow where
        pilot/batch runs sequence parse-then-query. If a source file is
        rewritten (e.g. by ``_extract_patch_slice``) after the CPG, mtime
        advances and we rebuild.
        """
        cpg_mtime = output.stat().st_mtime
        if source.is_file():
            return source.stat().st_mtime <= cpg_mtime
        for p in source.rglob("*"):
            if p.is_file() and p.stat().st_mtime > cpg_mtime:
                return False
        return True

    def parse(self, source: Path, output: Path) -> Path:
        """Build a CPG binary from a JS source file or directory.

        Skips the joern-parse subprocess when ``output`` already exists and is
        newer than every input file under ``source``. Saves 10-15 min per
        re-run on large packages (lodash). Set ``DELTAPOV_FORCE_CPG_REBUILD=1``
        to bypass the cache (e.g. after upgrading Joern).
        """
        source = Path(source)
        output = Path(output)
        output.parent.mkdir(parents=True, exist_ok=True)

        if (
            output.exists()
            and output.stat().st_size > 0
            and not os.environ.get("DELTAPOV_FORCE_CPG_REBUILD")
            and self._cpg_is_fresh(source, output)
        ):
            return output

        # The container's initial cwd is
        # where Joern v4 has been seen to drop stray workspace project dirs.
        # Snapshot it now so we can scrub after the call.
        host_cwd = Path.cwd()

        result = subprocess.run(
            [self.joern_parse, str(source), "--output", str(output)],
            capture_output=True,
            text=True,
            timeout=self.timeout,
            cwd=output.parent,
            env=self._jvm_env(),
        )
        self._scrub_stray_workspace(host_cwd, host_cwd / "workspace")
        if result.returncode != 0:
            raise JoernError(
                f"joern-parse failed (exit={result.returncode}): "
                f"{result.stderr.strip() or result.stdout.strip()}"
            )
        if not output.exists():
            raise JoernError(f"joern-parse exited 0 but output file missing: {output}")
        return output

    def query(self, cpg: Path, scala_query: str) -> str:
        """Run a Scala expression against ``cpg`` and return raw stdout.

        Callers parse the textual output themselves — Joern's REPL printing is
        query-dependent so we don't impose a single schema here.
        """
        cpg = Path(cpg)
        if not cpg.exists():
            raise JoernError(f"CPG not found: {cpg}")

        # Joern v4 --script requires a real file path; stdin ("-") is rejected.
        script = f'importCpg("{cpg}")\nprintln({scala_query})\n'
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".sc", delete=False, encoding="utf-8"
        ) as fh:
            fh.write(script)
            script_path = fh.name
        host_cwd = Path.cwd()
        try:
            result = subprocess.run(
                [self.joern, "--script", script_path],
                capture_output=True,
                text=True,
                timeout=self.timeout,
                cwd=cpg.parent,
                env=self._jvm_env(),
            )
        finally:
            Path(script_path).unlink(missing_ok=True)
            self._scrub_stray_workspace(host_cwd, host_cwd / "workspace")
        if result.returncode != 0:
            raise JoernError(
                f"joern --script failed (exit={result.returncode}): "
                f"{result.stderr.strip() or result.stdout.strip()}"
            )
        return result.stdout
