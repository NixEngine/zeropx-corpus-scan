"""Tests for --recursive walk behaviour and symlink-escape guard."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from corpus_scan.audit import audit_corpus


def test_default_is_non_recursive(tmp_path: Path) -> None:
    (tmp_path / "top.md").write_text("# top", encoding="utf-8")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "buried.md").write_text("# buried", encoding="utf-8")

    payload = audit_corpus(root=tmp_path, out=tmp_path / "out")
    names = [f["name"] for f in payload["files"]]
    assert "top.md" in names
    assert "buried.md" not in names
    assert payload["recursive"] is False


def test_recursive_descends_into_subdirs(tmp_path: Path) -> None:
    (tmp_path / "top.md").write_text("# top", encoding="utf-8")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "buried.md").write_text("# buried", encoding="utf-8")
    (sub / "nested").mkdir()
    (sub / "nested" / "deeper.md").write_text("# deeper", encoding="utf-8")

    payload = audit_corpus(root=tmp_path, out=tmp_path / "out", recursive=True)
    names = sorted(f["name"] for f in payload["files"])
    assert names == ["buried.md", "deeper.md", "top.md"]
    assert payload["recursive"] is True

    # Relative paths must be POSIX and rooted at --root
    rels = sorted(f["relative_path"] for f in payload["files"])
    assert "sub/buried.md" in rels
    assert "sub/nested/deeper.md" in rels
    assert "top.md" in rels


def test_recursive_respects_extensions(tmp_path: Path) -> None:
    (tmp_path / "keep.md").write_text("# keep", encoding="utf-8")
    (tmp_path / "skip.log").write_text("logs", encoding="utf-8")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "also_keep.json").write_text("{}", encoding="utf-8")
    (sub / "also_skip.bin").write_bytes(b"\x00\x01")

    payload = audit_corpus(root=tmp_path, out=tmp_path / "out", recursive=True)
    names = sorted(f["name"] for f in payload["files"])
    assert names == ["also_keep.json", "keep.md"]


def test_recursive_stem_grouping_across_subdirs(tmp_path: Path) -> None:
    """Same-stem files in different subdirs should still cluster by stem."""
    (tmp_path / "report.md").write_text("# md", encoding="utf-8")
    sub = tmp_path / "machine"
    sub.mkdir()
    (sub / "report.jsonl").write_text('{"a":1}\n', encoding="utf-8")

    payload = audit_corpus(root=tmp_path, out=tmp_path / "out", recursive=True)
    groups = {g["stem"]: g for g in payload["representation_groups"]}
    assert "report" in groups
    assert len(groups["report"]["files"]) == 2


@pytest.mark.skipif(
    sys.platform.startswith("win") and not os.environ.get("CORPUS_SCAN_SYMLINK_TEST"),
    reason="Symlinks on Windows require developer mode or admin; set CORPUS_SCAN_SYMLINK_TEST=1 to force",
)
def test_symlink_escape_is_skipped(tmp_path: Path) -> None:
    """A file symlink pointing outside --root should be silently skipped."""
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "hostile.md"
    outside_file.write_text("# hostile", encoding="utf-8")

    root = tmp_path / "root"
    root.mkdir()
    (root / "legit.md").write_text("# legit", encoding="utf-8")
    link = root / "escape.md"
    try:
        link.symlink_to(outside_file)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlink not supported here: {exc}")

    payload = audit_corpus(root=root, out=tmp_path / "out", recursive=True)
    names = sorted(f["name"] for f in payload["files"])
    # `escape.md` points outside `root` -> should be filtered out
    assert names == ["legit.md"]


def test_recursive_empty_tree_is_clean(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    (empty / "deeper").mkdir()
    payload = audit_corpus(root=empty, out=tmp_path / "out", recursive=True)
    assert payload["summary"]["file_count"] == 0
    assert payload["summary"]["total_bytes"] == 0
