"""Golden end-to-end test of the PBT backend.

Runs IMPLEMENT and EXECUTE against the REAL vulnerable package in
Docker: patch-derived K_Δ -> generator -> fast-check shrink -> authoritative
verdict. Skipped unless a Docker daemon is up AND the per-package sandbox image
exists:

    docker build --build-arg PACKAGE=lodash --build-arg VERSION=4.17.4 \
        -t deltapov-sandbox:lodash-4.17.4 -f Dockerfile.sandbox .
"""
import pytest

from deltapov.dte.taint_signature import TaintSignature
from deltapov.synthesis.strategies.proto_pollution import ProtoPollutionStrategy
from deltapov.synthesis.pbt_execute import run_pbt_execute

_IMAGE = "deltapov-sandbox:lodash-4.17.4"


def _golden_available() -> bool:
    try:
        import docker
        client = docker.from_env()
        client.ping()
        client.images.get(_IMAGE)
        return True
    except Exception:
        return False


requires_golden = pytest.mark.skipif(
    not _golden_available(),
    reason=f"needs a Docker daemon + the {_IMAGE} image (see module docstring)",
)


@requires_golden
def test_golden_lodash_cve_2019_10744_confirmed():
    """Real lodash@4.17.4 defaultsDeep: the patch-derived constructor key, sampled
    by the PBT generator, must trigger Object.prototype pollution end-to-end."""
    from deltapov.validator.docker_runner import DockerRunner

    sig = TaintSignature(
        cve_id="CVE-2019-10744", cwe="CWE-1321", package="lodash",
        # The patch's added guard (constructor); __proto__ was already guarded
        # pre-fix, so K_Δ for THIS patch = {constructor} (+ a typeof over-extraction).
        delta=["if (key === 'constructor' && typeof object[key] === 'function') {"],
    )
    runner = DockerRunner(image=_IMAGE, timeout_seconds=60)
    v = run_pbt_execute(
        sig, ProtoPollutionStrategy(), runner=runner,
        introspection={"api": "defaultsDeep", "version": "4.17.4"},
        sandbox_package=None,  # lodash + fast-check are baked into the image
    )
    assert v.success is True, f"expected confirmed, got {v.extra.get('reason_code')}"
    assert v.extra["reason_code"] == "confirmed"
    # The witness key is the patch-derived attack vector, not __proto__.
    assert v.extra["witness"]["witness"]["key"] == "constructor"
