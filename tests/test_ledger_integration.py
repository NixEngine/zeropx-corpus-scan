"""Tests for the optional receipt-chain integration.

Skips gracefully if `receipt-chain` isn't installed.
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip(
    "receipt_chain",
    reason="receipt-chain not installed — install with pip install zeropx-corpus-scan[ledger]",
)

from corpus_scan import audit_corpus
from corpus_scan.ledger_integration import append_inventory_to_ledger


def _make(tmp_path: Path, name: str, body: bytes | str) -> Path:
    p = tmp_path / name
    if isinstance(body, str):
        p.write_text(body, encoding="utf-8")
    else:
        p.write_bytes(body)
    return p


def _run_a_scan(tmp_path: Path) -> Path:
    _make(tmp_path, "a.md", "# heading\ntext\n")
    _make(tmp_path, "b.json", '{"k": 1}')
    out = tmp_path / "reports"
    audit_corpus(root=tmp_path, out=out)
    return out


def test_append_inventory_to_ledger_creates_entry(tmp_path: Path) -> None:
    from receipt_chain import verify_ledger

    out = _run_a_scan(tmp_path)
    ledger = tmp_path / "corpus.jsonl"
    entry = append_inventory_to_ledger(out, ledger, tag="test")

    assert entry["sequence"] == 0
    assert entry["ledger_tag"] == "test"
    ev = entry["event"]
    assert ev["kind"] == "corpus-scan-inventory"
    assert ev["tool"] == "corpus-scan"
    assert ev["file_count"] == 2
    assert ev["total_bytes"] > 0
    assert "inventory_sha256" in ev
    assert len(ev["inventory_sha256"]) == 64  # hex

    r = verify_ledger(ledger, tag="test")
    assert r["chain_valid"] is True
    assert r["entry_count"] == 1


def test_append_two_inventories_chains(tmp_path: Path) -> None:
    from receipt_chain import read_entries

    d1 = tmp_path / "s1"
    d1.mkdir()
    d2 = tmp_path / "s2"
    d2.mkdir()
    _make(d1, "a.md", "# one\n")
    _make(d2, "a.md", "# two\n")
    o1 = d1 / "out"
    o2 = d2 / "out"
    audit_corpus(root=d1, out=o1)
    audit_corpus(root=d2, out=o2)

    ledger = tmp_path / "chain.jsonl"
    append_inventory_to_ledger(o1, ledger, tag="batch")
    append_inventory_to_ledger(o2, ledger, tag="batch")

    entries = read_entries(ledger)
    assert len(entries) == 2
    assert entries[1]["previous_entry_sha256"] == entries[0]["entry_sha256"]


def test_append_same_inventory_twice_is_idempotent(tmp_path: Path) -> None:
    from receipt_chain import read_entries

    out = _run_a_scan(tmp_path)
    ledger = tmp_path / "corpus.jsonl"
    a = append_inventory_to_ledger(out, ledger)
    b = append_inventory_to_ledger(out, ledger)
    assert a == b
    assert len(read_entries(ledger)) == 1


def test_extras_merge_into_event(tmp_path: Path) -> None:
    out = _run_a_scan(tmp_path)
    ledger = tmp_path / "corpus.jsonl"
    entry = append_inventory_to_ledger(
        out, ledger, extras={"matter_id": "M-2026-001", "reviewer": "you"}
    )
    assert entry["event"]["matter_id"] == "M-2026-001"
    assert entry["event"]["reviewer"] == "you"


def test_ledger_captures_recursive_and_detect_format_flags(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    _make(tmp_path, "top.md", "# top\n")
    _make(tmp_path / "sub", "buried.pdf", b"%PDF-1.7\n")

    out = tmp_path / "out"
    audit_corpus(root=tmp_path, out=out, recursive=True, detect_format_hint=True)
    ledger = tmp_path / "l.jsonl"
    entry = append_inventory_to_ledger(out, ledger)
    ev = entry["event"]
    assert ev["recursive"] is True
    assert ev["detect_format"] is True
    # detect_format_hint=True auto-widens extensions to include binary formats
    assert ".pdf" in ev["extensions_included"]


def test_missing_inventory_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="INVENTORY.json"):
        append_inventory_to_ledger(tmp_path, tmp_path / "l.jsonl")
