"""Tests for magic-byte format detection."""

from __future__ import annotations

from pathlib import Path

import pytest

from corpus_scan.audit import audit_corpus
from corpus_scan.format_detect import (
    detect_format,
    format_disagreement,
)


def _make(tmp_path: Path, name: str, body: bytes) -> Path:
    p = tmp_path / name
    p.write_bytes(body)
    return p


def test_detect_pdf(tmp_path: Path) -> None:
    p = _make(tmp_path, "a.pdf", b"%PDF-1.7\n... rest ignored ...")
    assert detect_format(p) == "pdf"


def test_detect_png(tmp_path: Path) -> None:
    p = _make(tmp_path, "a.png", b"\x89PNG\r\n\x1a\n" + b"IHDR..." * 4)
    assert detect_format(p) == "png"


def test_detect_jpeg(tmp_path: Path) -> None:
    p = _make(tmp_path, "a.jpg", b"\xff\xd8\xff\xe0" + b"JFIF")
    assert detect_format(p) == "jpeg"


def test_detect_gif(tmp_path: Path) -> None:
    p = _make(tmp_path, "a.gif", b"GIF89a" + b"..." * 5)
    assert detect_format(p) == "gif"


def test_detect_zip_and_zip_family(tmp_path: Path) -> None:
    # Plain zip
    z = _make(tmp_path, "a.zip", b"PK\x03\x04" + b"\x00" * 20)
    assert detect_format(z) == "zip"
    # DOCX / XLSX / EPUB / APK — same magic
    d = _make(tmp_path, "b.docx", b"PK\x03\x04" + b"\x00" * 20)
    assert detect_format(d) == "zip"


def test_detect_gzip(tmp_path: Path) -> None:
    p = _make(tmp_path, "a.gz", b"\x1f\x8b\x08\x00")
    assert detect_format(p) == "gzip"


def test_detect_sqlite3(tmp_path: Path) -> None:
    p = _make(tmp_path, "a.db", b"SQLite format 3\x00" + b"." * 8)
    assert detect_format(p) == "sqlite3"


def test_detect_elf(tmp_path: Path) -> None:
    p = _make(tmp_path, "a.bin", b"\x7fELF\x02\x01\x01\x00")
    assert detect_format(p) == "elf"


def test_detect_pe(tmp_path: Path) -> None:
    p = _make(tmp_path, "a.exe", b"MZ" + b"\x00" * 30)
    assert detect_format(p) == "pe"


def test_detect_wasm(tmp_path: Path) -> None:
    p = _make(tmp_path, "a.wasm", b"\x00asm\x01\x00\x00\x00")
    assert detect_format(p) == "wasm"


def test_detect_returns_none_for_empty(tmp_path: Path) -> None:
    p = _make(tmp_path, "empty.bin", b"")
    assert detect_format(p) is None


def test_detect_returns_none_for_unknown_bytes(tmp_path: Path) -> None:
    p = _make(tmp_path, "mystery.bin", b"XYZBLAH_NOT_A_KNOWN_MAGIC")
    assert detect_format(p) is None


def test_format_disagreement_pdf_extension_but_not_pdf(tmp_path: Path) -> None:
    p = _make(tmp_path, "a.pdf", b"NOT_A_PDF_HEADER")
    detected = detect_format(p)  # None
    note = format_disagreement(p, detected)
    assert note == "extension .pdf but detected None"


def test_format_disagreement_png_extension_but_actually_pdf(tmp_path: Path) -> None:
    # Someone renamed a PDF to .png — classic malware / mislabel scenario
    p = _make(tmp_path, "a.png", b"%PDF-1.7")
    detected = detect_format(p)
    assert detected == "pdf"
    note = format_disagreement(p, detected)
    assert note == "extension .png but detected pdf"


def test_format_disagreement_agrees(tmp_path: Path) -> None:
    p = _make(tmp_path, "a.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 8)
    detected = detect_format(p)
    assert detected == "png"
    assert format_disagreement(p, detected) is None


def test_format_disagreement_ignores_txt(tmp_path: Path) -> None:
    p = _make(tmp_path, "a.txt", b"whatever")
    # No expected magic for .txt; disagreement is undefined here → None
    assert format_disagreement(p, detect_format(p)) is None


def test_audit_corpus_with_detect_format_records_field(tmp_path: Path) -> None:
    _make(tmp_path, "a.pdf", b"%PDF-1.7\n" + b"..." * 5)
    _make(tmp_path, "b.zip", b"PK\x03\x04" + b"\x00" * 20)
    _make(tmp_path, "c.md", b"# heading\ntext\n")
    payload = audit_corpus(root=tmp_path, out=tmp_path / "out", detect_format_hint=True)
    assert payload["detect_format"] is True
    by_name = {r["name"]: r for r in payload["files"]}
    # PDF and ZIP got detected
    assert by_name["a.pdf"]["format_detected"] == "pdf"
    assert by_name["b.zip"]["format_detected"] == "zip"
    # Markdown has no magic — reports None
    assert by_name["c.md"]["format_detected"] is None
    # No disagreements — all extensions match
    for r in payload["files"]:
        assert "format_disagreement" not in r


def test_audit_corpus_flags_disagreement(tmp_path: Path) -> None:
    # PNG extension but PDF magic
    _make(tmp_path, "hostile.png", b"%PDF-1.7\n...")
    _make(tmp_path, "ok.png", b"\x89PNG\r\n\x1a\n" + b"..." * 4)
    payload = audit_corpus(root=tmp_path, out=tmp_path / "out", detect_format_hint=True)
    hostile = next(r for r in payload["files"] if r["name"] == "hostile.png")
    ok = next(r for r in payload["files"] if r["name"] == "ok.png")
    assert hostile["format_disagreement"] == "extension .png but detected pdf"
    assert "format_disagreement" not in ok
    assert payload["summary"]["format_disagreement_count"] == 1


def test_audit_corpus_without_detect_format_omits_field(tmp_path: Path) -> None:
    _make(tmp_path, "a.md", b"# heading")
    payload = audit_corpus(root=tmp_path, out=tmp_path / "out")
    assert payload["detect_format"] is False
    assert "format_detected" not in payload["files"][0]
    assert "format_disagreement_count" not in payload["summary"]


def test_audit_corpus_detect_format_widens_default_extensions(tmp_path: Path) -> None:
    # Create files whose extensions are outside DEFAULT_TEXT_EXTENSIONS
    _make(tmp_path, "a.pdf", b"%PDF-")
    _make(tmp_path, "b.zip", b"PK\x03\x04")
    payload = audit_corpus(root=tmp_path, out=tmp_path / "out", detect_format_hint=True)
    names = {r["name"] for r in payload["files"]}
    assert "a.pdf" in names
    assert "b.zip" in names


def test_audit_corpus_explicit_extensions_beats_widening(tmp_path: Path) -> None:
    # User passes extensions=(".md",) explicitly — no widening should happen
    _make(tmp_path, "a.pdf", b"%PDF-")
    _make(tmp_path, "b.md", b"# hi")
    payload = audit_corpus(
        root=tmp_path, out=tmp_path / "out",
        detect_format_hint=True, extensions=(".md",),
    )
    names = {r["name"] for r in payload["files"]}
    assert names == {"b.md"}
