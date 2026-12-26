"""Unit tests for dedup and PDF partition primitives."""

from __future__ import annotations

import pytest

from corpus_scan.dedup import (
    group_by_stem,
    exact_duplicates,
    choose_representation,
    DEFAULT_PRIORITY,
)
from corpus_scan.pdf_jobs import partition_pdf_pages


def test_group_by_stem_collapses_extensions() -> None:
    records = [
        {"stem": "report", "extension": ".md", "name": "report.md"},
        {"stem": "report", "extension": ".jsonl", "name": "report.jsonl"},
        {"stem": "other", "extension": ".md", "name": "other.md"},
    ]
    groups = group_by_stem(records)
    assert set(groups.keys()) == {"report", "other"}
    assert len(groups["report"]) == 2
    assert len(groups["other"]) == 1


def test_exact_duplicates_finds_only_multi_member_groups() -> None:
    records = [
        {"sha256": "a" * 64, "bytes": 10, "name": "one.md"},
        {"sha256": "a" * 64, "bytes": 10, "name": "one_copy.md"},
        {"sha256": "b" * 64, "bytes": 20, "name": "solo.md"},
        {"sha256": "c" * 64, "bytes": 30, "name": "third.md"},
        {"sha256": "c" * 64, "bytes": 30, "name": "third_copy.md"},
    ]
    dups = exact_duplicates(records)
    assert len(dups) == 2
    hashes = {d["sha256"] for d in dups}
    assert hashes == {"a" * 64, "c" * 64}
    for entry in dups:
        assert len(entry["files"]) == 2


def test_choose_representation_prefers_md() -> None:
    group = [
        {"name": "report.jsonl", "extension": ".jsonl"},
        {"name": "report.md", "extension": ".md"},
        {"name": "report.json", "extension": ".json"},
    ]
    rep = choose_representation(group)
    assert rep["semantic_representative"] == "report.md"
    assert set(rep["machine_adjuncts"]) == {"report.jsonl", "report.json"}


def test_choose_representation_falls_through_priority() -> None:
    group = [
        {"name": "report.jsonl", "extension": ".jsonl"},
        {"name": "report.json", "extension": ".json"},
    ]
    rep = choose_representation(group)
    assert rep["semantic_representative"] == "report.jsonl"


def test_choose_representation_first_wins_when_no_priority_hits() -> None:
    group = [
        {"name": "report.wat", "extension": ".wat"},
        {"name": "report.wut", "extension": ".wut"},
    ]
    rep = choose_representation(group)
    assert rep["semantic_representative"] == "report.wat"
    assert rep["machine_adjuncts"] == ["report.wut"]


def test_partition_pdf_pages_covers_range_without_overlap() -> None:
    assert partition_pdf_pages(250, chunk_size=100) == [
        (1, 100, 100), (101, 200, 100), (201, 250, 50)
    ]


def test_partition_pdf_pages_handles_small_input() -> None:
    assert partition_pdf_pages(50, chunk_size=100) == [(1, 50, 50)]


def test_partition_pdf_pages_handles_zero_pages() -> None:
    assert partition_pdf_pages(0) == []


def test_partition_pdf_pages_rejects_bad_chunk_size() -> None:
    with pytest.raises(ValueError):
        partition_pdf_pages(10, chunk_size=0)
    with pytest.raises(ValueError):
        partition_pdf_pages(10, chunk_size=-1)
