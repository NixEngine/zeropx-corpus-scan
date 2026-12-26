"""Unit tests for the core scanners.

Every test builds a synthetic file, runs one scanner, asserts on the
returned dict. Nothing crosses into the network, no real corpus is
required.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from corpus_scan.core import (
    scan_bytes,
    scan_markdown,
    scan_json_prefix,
    scan_csv,
    scan_jsonl_first,
    sha256_file,
)


def test_scan_bytes_counts_lf_and_hashes(tmp_path: Path) -> None:
    p = tmp_path / "sample.txt"
    payload = b"alpha\nbeta\ngamma"  # no trailing LF
    p.write_bytes(payload)
    r = scan_bytes(p)
    assert r["bytes"] == len(payload)
    assert r["sha256"] == hashlib.sha256(payload).hexdigest()
    assert r["lf_count"] == 2
    # No trailing LF -> +1 counted line beyond LF count
    assert r["line_count_binary_lf"] == 3
    assert r["max_line_bytes"] == len(b"gamma")
    assert r["nul_bytes"] == 0
    assert r["high_bytes"] == 0
    assert r["utf8_strict_valid"] is True


def test_scan_bytes_detects_invalid_utf8(tmp_path: Path) -> None:
    p = tmp_path / "b.bin"
    p.write_bytes(b"\xff\xfe\xfd extremely non-utf8")
    r = scan_bytes(p)
    assert r["utf8_strict_valid"] is False
    assert r["utf8_error"] is not None
    assert r["high_bytes"] >= 3


def test_scan_bytes_counts_nul(tmp_path: Path) -> None:
    p = tmp_path / "z.bin"
    p.write_bytes(b"a\x00b\x00\x00c")
    r = scan_bytes(p)
    assert r["nul_bytes"] == 3


def test_scan_markdown_extracts_headings_and_fences(tmp_path: Path) -> None:
    p = tmp_path / "d.md"
    p.write_text(
        "# Title\n"
        "\n"
        "some text\n"
        "## Sub\n"
        "```python\n"
        "print(1)\n"
        "```\n"
        "\n"
        "| a | b |\n"
        "|---|---|\n"
        "| 1 | 2 |\n",
        encoding="utf-8",
    )
    r = scan_markdown(p)
    assert r["heading_total"] == 2
    assert r["heading_counts"]["1"] == 1
    assert r["heading_counts"]["2"] == 1
    assert r["fence_markers"] == 2  # opening + closing
    assert r["table_candidate_lines"] == 3
    assert r["headings"][0]["text"] == "Title"


def test_scan_json_prefix_returns_key_candidates(tmp_path: Path) -> None:
    p = tmp_path / "d.json"
    p.write_text('{"alpha": 1, "beta": {"gamma": 2}, "delta_key": [1,2,3]}', encoding="utf-8")
    r = scan_json_prefix(p)
    keys = r["prefix_key_candidates"]
    assert "alpha" in keys
    assert "beta" in keys
    assert "gamma" in keys
    assert "delta_key" in keys


def test_scan_jsonl_first_parses_first_record(tmp_path: Path) -> None:
    p = tmp_path / "d.jsonl"
    p.write_text('{"record_type":"header","k":1}\n{"other":true}\n', encoding="utf-8")
    r = scan_jsonl_first(p)
    assert r["first_record_parse"] == "PASS"
    assert r["first_record_type"] == "header"
    assert r["first_record_keys"] == ["k", "record_type"]


def test_scan_jsonl_first_flags_invalid_json(tmp_path: Path) -> None:
    p = tmp_path / "d.jsonl"
    p.write_text("this is not json\n{\"ok\":1}\n", encoding="utf-8")
    r = scan_jsonl_first(p)
    assert r["first_record_parse"] == "INVALID"
    assert "first_record_error" in r


def test_scan_csv_returns_shape(tmp_path: Path) -> None:
    p = tmp_path / "d.csv"
    p.write_text("a,b,c\n1,2,3\n4,5,6,7\n", encoding="utf-8")
    r = scan_csv(p)
    assert r["csv_rows"] == 3
    assert r["csv_header"] == ["a", "b", "c"]
    assert set(r["csv_widths"]) == {3, 4}


def test_sha256_file_matches_hashlib(tmp_path: Path) -> None:
    p = tmp_path / "blob"
    payload = b"the quick brown fox " * 500
    p.write_bytes(payload)
    assert sha256_file(p) == hashlib.sha256(payload).hexdigest()
