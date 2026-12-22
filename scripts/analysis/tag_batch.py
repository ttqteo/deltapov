"""Tag batches with human-readable names so they're referenceable.

Tags are stored in ``results/corpus/batch_tags.json`` as ``{identifier: tag}``
where identifier is a ``batch_label`` (e.g. ``batch-012``) or a raw ``batch_id``.
The tag (e.g. ``s3-latest``) can then be used wherever a batch is referenced,
such as in the HTML report.

Usage:
    python -m scripts.analysis.tag_batch set batch-012 s3-latest
    python -m scripts.analysis.tag_batch set batch-027 s4-full-joern
    python -m scripts.analysis.tag_batch list
    python -m scripts.analysis.tag_batch rm batch-012
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from scripts._paths import ROOT

PILOT = ROOT / "results/corpus"
TAGS = PILOT / "batch_tags.json"


def load_tags() -> dict:
    if TAGS.exists():
        return json.loads(TAGS.read_text(encoding="utf-8"))
    return {}


def save_tags(tags: dict) -> None:
    TAGS.write_text(json.dumps(tags, indent=2, sort_keys=True), encoding="utf-8")
    _rebuild_report()


def _rebuild_report() -> None:
    """Regenerate index.html so the new tag shows immediately."""
    try:
        from deltapov.scripts.build_pilot_report import build_html_report
        build_html_report(PILOT)
    except Exception as exc:  # best-effort — tag is still saved
        print(f"(index.html not rebuilt: {exc})", file=sys.stderr)


def _known_identifiers() -> set[str]:
    """All batch_label + batch_id seen in history (for a friendly warning)."""
    ids: set[str] = set()
    hp = PILOT / "history.jsonl"
    if hp.exists():
        for line in hp.read_text(encoding="utf-8").splitlines():
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            for k in ("batch_label", "batch_id"):
                if r.get(k):
                    ids.add(r[k])
    return ids


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    cmd = argv[0]
    tags = load_tags()

    if cmd == "list":
        if not tags:
            print("(no tags)")
        for ident, tag in sorted(tags.items(), key=lambda kv: kv[1]):
            print(f"  {tag:20} -> {ident}")
        return 0

    if cmd == "set":
        if len(argv) != 3:
            print("usage: tag_batch.py set <batch_label|batch_id> <tag>", file=sys.stderr)
            return 2
        ident, tag = argv[1], argv[2]
        if ident not in _known_identifiers():
            print(f"warning: {ident!r} not found in history.jsonl (tagging anyway)",
                  file=sys.stderr)
        tags[ident] = tag
        save_tags(tags)
        print(f"tagged {ident} -> {tag}")
        return 0

    if cmd == "rm":
        if len(argv) != 2:
            print("usage: tag_batch.py rm <batch_label|batch_id>", file=sys.stderr)
            return 2
        if tags.pop(argv[1], None) is None:
            print(f"no tag on {argv[1]}", file=sys.stderr)
            return 1
        save_tags(tags)
        print(f"removed tag on {argv[1]}")
        return 0

    print(f"unknown command {cmd!r} (set|list|rm)", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
