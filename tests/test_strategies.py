"""Tests for the three concrete PoVStrategy implementations.

Contract under test:
- ``constraints(sig)`` returns SMT-LIB2 fragments that pin the dangerous
  shape (key name / shell separator / ``../`` segment).
- ``build_pov_template(sig, model)`` returns a SKELETON with a
  ``{{TRIGGER_CALL}}`` placeholder. The skeleton names the real package and
  carries a success-marker print site, but never invents a concrete API call
  — that's the LLM concretizer's job, fed at runtime with the package's
  actual API surface.
- ``oracle(stdout)`` returns True only when the per-CWE success marker is
  present (plus, for path-traversal, evidence the traversal succeeded).
"""
from __future__ import annotations

import pytest

from deltapov.dte.path_diff import TaintPath
from deltapov.dte.taint_signature import TaintSignature
from deltapov.synthesis.strategies import (
    CommandInjectionStrategy,
    PathTraversalStrategy,
    ProtoPollutionStrategy,
)


_MARKER = "DELTAPOV_TRIGGERED"


def _sig(cwe: str, package: str = "victim", sigma=("source",)) -> TaintSignature:
    return TaintSignature(
        cve_id="CVE-X",
        cwe=cwe,
        package=package,
        sigma=list(sigma),
        pi=[TaintPath(("source", "sink"))],
        delta=["if (key === '__proto__') return"],
        not_san=["__proto__ guard"],
    )


# ProtoPollutionStrategy (CWE-1321)

def test_proto_pollution_cwe_id():
    assert ProtoPollutionStrategy().cwe() == "CWE-1321"


def test_proto_pollution_constraints_force_dangerous_key():
    # _sig has delta mentioning __proto__ only → constraint narrows to that key
    smt = ProtoPollutionStrategy().constraints(_sig("CWE-1321"))
    assert "__proto__" in smt
    assert "(assert" in smt


def test_proto_pollution_constraints_all_keys_when_delta_empty():
    from deltapov.dte.taint_signature import TaintSignature
    sig = TaintSignature(cve_id="X", cwe="CWE-1321", package="p", delta=[])
    smt = ProtoPollutionStrategy().constraints(sig)
    assert "__proto__" in smt
    assert "constructor" in smt
    assert "prototype" in smt


def test_proto_pollution_template_is_a_skeleton_with_placeholder():
    sig = _sig("CWE-1321", package="lodash")
    code = ProtoPollutionStrategy().build_pov_template(sig, model={"key": "__proto__"})
    assert "lodash" in code
    assert "{{TRIGGER_CALL}}" in code
    assert _MARKER in code
    # Skeleton must NOT pre-bake a concrete API call (that's the LLM's job).
    assert ".merge(" not in code
    assert ".defaultsDeep(" not in code


def test_proto_pollution_oracle_recognises_marker():
    s = ProtoPollutionStrategy()
    assert s.oracle(f"...{_MARKER}...")
    assert not s.oracle("DELTAPOV_PWN")  # legacy marker no longer accepted
    assert not s.oracle("nothing happened")


# CommandInjectionStrategy (CWE-78)

def test_command_injection_cwe_id():
    assert CommandInjectionStrategy().cwe() == "CWE-78"


def test_command_injection_constraints_contain_shell_metacharacter():
    smt = CommandInjectionStrategy().constraints(_sig("CWE-78"))
    assert "(assert" in smt
    assert any(meta in smt for meta in [";", "&&", "|", "$("])


def test_command_injection_delta_unchanged_when_no_known_guard():
    """Backward compat: Δ that doesn't match any of the recognised
    sanitizer patterns (parseInt / regex / API change) leaves the formula
    identical to the base disjunction. The default _sig fixture has a
    ProtoPoll-style Δ that shouldn't trigger CmdInj guards."""
    smt = CommandInjectionStrategy().constraints(_sig("CWE-78"))
    assert "Δ guards detected" not in smt
    assert "numeric-coercion" not in smt


def test_command_injection_delta_detects_parseInt():
    """pidusage-style patch (``pid = parseInt(pid, 10)``) — extractor adds
    a numeric-coercion clause + provenance comment so any extra Z3
    behaviour traces back to that specific Δ line."""
    from deltapov.dte.taint_signature import TaintSignature
    sig = TaintSignature(
        cve_id="CVE-2017-16034", cwe="CWE-78", package="pidusage",
        delta=["pid = parseInt(pid, 10)"],
    )
    smt = CommandInjectionStrategy().constraints(sig)
    assert "numeric-coercion" in smt
    assert "Δ guards detected: numeric-coercion" in smt
    assert "(re.range \"0\" \"9\")" in smt


def test_command_injection_delta_detects_whitelist_validator():
    """dns-sync-style patch (``isValidHostName(hostname)`` wrapping
    ``ValidHostnameRegex.test(...)``) — extractor marks regex-validator.
    No extra clause: any shell metachar already lies outside the whitelist."""
    from deltapov.dte.taint_signature import TaintSignature
    sig = TaintSignature(
        cve_id="CVE-2014-9682", cwe="CWE-78", package="dns-sync",
        delta=[
            'var ValidHostnameRegex = new RegExp("^[A-Za-z0-9-]+$");',
            "function isValidHostName(hostname) { return ValidHostnameRegex.test(hostname); }",
        ],
    )
    smt = CommandInjectionStrategy().constraints(sig)
    assert "regex-validator" in smt


def test_command_injection_delta_detects_api_change():
    """async-git / arpping-style patch (``exec`` → ``spawn`` / ``execFile``
    with argv array) — extractor marks api-change-to-argv. No extra
    clause: the exploit window closes structurally, not at value level."""
    from deltapov.dte.taint_signature import TaintSignature
    sig = TaintSignature(
        cve_id="CVE-2020-28490", cwe="CWE-78", package="async-git",
        delta=["const { spawn } = require('child_process');"],
    )
    smt = CommandInjectionStrategy().constraints(sig)
    assert "api-change-to-argv" in smt


def test_command_injection_delta_combines_multiple_guards():
    """Hypothetical patch installing BOTH a numeric coercion AND switching
    to argv API — both markers should land in the comment header."""
    from deltapov.dte.taint_signature import TaintSignature
    sig = TaintSignature(
        cve_id="HYP", cwe="CWE-78", package="x",
        delta=["pid = parseInt(pid, 10)",
               "const { execFile } = require('child_process');"],
    )
    smt = CommandInjectionStrategy().constraints(sig)
    assert "numeric-coercion" in smt
    assert "api-change-to-argv" in smt


def test_command_injection_template_is_a_skeleton_with_placeholder():
    sig = _sig("CWE-78", package="some-cli")
    code = CommandInjectionStrategy().build_pov_template(sig, model={"payload": "; touch /tmp/x"})
    assert "some-cli" in code
    assert "{{TRIGGER_CALL}}" in code
    assert _MARKER in code
    # Skeleton checks for a planted marker file, not a hard-coded exec call.
    assert "fs.existsSync" in code


def test_command_injection_template_lists_multiple_separators():
    # Root cause of CmdInj variance (constraint-separator-mismatch): the Z3
    # model pins ONE separator (e.g. '|'), but the working separator is
    # package-specific — im-metadata needs newline, diskusage-ng needs $().
    # The template must give the LLM the full menu + note it's package-specific
    # so success doesn't hinge on temperature luck deviating from the single pick.
    sig = _sig("CWE-78", package="im-metadata")
    code = CommandInjectionStrategy().build_pov_template(sig, model={"payload": "|"})
    assert "\\n" in code          # newline separator (im-metadata real bypass)
    assert "$(" in code           # command substitution (diskusage-ng real bypass)
    assert "package-specific" in code.lower()


def test_command_injection_constraints_include_newline_separator():
    # The base disjunction must model newline (SMT-LIB escape \u{0a}); otherwise
    # Z3 can never produce the im-metadata bypass and the LLM discovers it unaided.
    smt = CommandInjectionStrategy().constraints(_sig("CWE-78"))
    assert "newline" in smt.lower()
    assert r"\u{0a}" in smt


def test_command_injection_oracle_recognises_marker():
    s = CommandInjectionStrategy()
    assert s.oracle(_MARKER)
    assert not s.oracle("DELTAPOV_PWN")  # legacy marker no longer accepted
    assert not s.oracle("usage: foo")


# PathTraversalStrategy (CWE-22)

def test_path_traversal_cwe_id():
    assert PathTraversalStrategy().cwe() == "CWE-22"


def test_path_traversal_constraints_require_dotdot():
    smt = PathTraversalStrategy().constraints(_sig("CWE-22"))
    assert ".." in smt
    assert "(assert" in smt


def test_path_traversal_template_is_a_skeleton_with_placeholder():
    sig = _sig("CWE-22", package="static-server")
    code = PathTraversalStrategy().build_pov_template(
        sig, model={"path": "../../../../etc/passwd"}
    )
    assert "static-server" in code
    assert "{{TRIGGER_CALL}}" in code
    assert _MARKER in code
    # Skeleton expects the LLM to populate a `leaked` variable; oracle
    # checks for /etc/passwd content alongside the marker.
    assert "leaked" in code


def test_path_traversal_cli_shape_emits_spawn_template():
    # When introspection reports a CLI package,
    # build_pov_template must emit a spawn+HTTP variant — NOT the
    # library-shape "require + handler" scaffold (which would deadlock).
    sig = _sig("CWE-22", package="hostr")
    code = PathTraversalStrategy().build_pov_template(
        sig,
        model={"path": "../../../../etc/passwd"},
        introspection={"shape": "cli", "main": "./bin/hostr"},
    )
    assert "spawn" in code
    assert "http.request" in code
    # Library-shape mocks must NOT appear in the CLI variant.
    assert "{{TRIGGER_CALL}}" not in code
    assert _MARKER in code


def test_path_traversal_library_shape_when_introspection_missing():
    # Backward-compat: no introspection → library template (the original
    # scaffold with {{TRIGGER_CALL}} for the LLM to fill).
    sig = _sig("CWE-22", package="lodash")
    code = PathTraversalStrategy().build_pov_template(
        sig, model={"path": "../"}
    )
    assert "{{TRIGGER_CALL}}" in code
    assert "spawn" not in code


def test_path_traversal_library_template_handles_autostart_server():
    # Packages that auto-start an HTTP server on require() (e.g.
    # m-server) can't be driven by mock req/res. The library template must
    # hook Server.prototype.listen to capture the auto-bound port, then issue
    # a REAL HTTP request to it, and force-exit so the listening server never
    # hangs the sandbox (the validation_timeout failure class).
    sig = _sig("CWE-22", package="m-server")
    code = PathTraversalStrategy().build_pov_template(
        sig, model={"path": "../../../../etc/passwd"}
    )
    # listen-hook to capture whatever port the package binds
    assert ".listen" in code and "Server.prototype" in code
    # real HTTP probe to the captured port (not mock req/res)
    assert "http.get" in code or "http.request" in code
    # force-exit so a listening event loop doesn't hang to the sandbox timeout
    assert "process.exit" in code
    # the LLM-fill placeholder is still present for the trigger call
    assert "{{TRIGGER_CALL}}" in code


def test_path_traversal_oracle_requires_marker_AND_passwd_content():
    s = PathTraversalStrategy()
    # Both pieces of evidence required: marker + /etc/passwd row.
    assert s.oracle(f"{_MARKER}\nroot:x:0:0:root:/root:/bin/bash")
    # Marker alone is not enough — the traversal might have failed silently.
    assert not s.oracle(_MARKER)
    assert not s.oracle("root:x:0:0:root:/root:/bin/bash")
    assert not s.oracle("file not found")
