"""Magic-byte-based file format detection.

Reads the first ~32 bytes of a file and returns a short format tag if
the header matches a known signature. Zero dependencies — no `python-
magic`, no `libmagic` binding, no external table download. The table
here is deliberately narrow: only formats that show up regularly in
audit / e-discovery corpora, and only signatures that are unambiguous
enough to make a confident call from the first few bytes.

Everything the walker doesn't recognise gets `None` and falls back to
the extension-based classification in `audit.audit_corpus`. This keeps
the tool honest — a `.pdf` file whose first bytes aren't `%PDF-` is
reported as such, not silently trusted.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

_MAGIC_LEN: int = 32


def _read_head(path: Path, n: int = _MAGIC_LEN) -> bytes:
    with path.open("rb") as f:
        return f.read(n)


def detect_format(path: Path) -> Optional[str]:
    """Return a short format tag or `None` if the file's head is unrecognised.

    Recognised tags (all lowercase, stable across releases):
        - "pdf"       — `%PDF-` header (PDF 1.x / 2.x)
        - "png"       — 8-byte PNG signature
        - "jpeg"      — `\\xff\\xd8\\xff` (baseline / progressive / JFIF / EXIF)
        - "gif"       — `GIF87a` / `GIF89a`
        - "zip"       — PK\\x03\\x04 (also DOCX, XLSX, JAR, EPUB, ODT, APK, ...)
        - "gzip"      — 1F 8B
        - "bzip2"     — BZh
        - "xz"        — FD 37 7A 58 5A 00
        - "zstd"      — 28 B5 2F FD
        - "sqlite3"   — "SQLite format 3\\x00"
        - "elf"       — 7F 45 4C 46
        - "pe"        — MZ header
        - "mach-o"    — CE FA ED FE / CF FA ED FE (32/64-bit LE)
        - "wasm"      — 00 61 73 6D
        - "utf8-bom"  — EF BB BF (helpful for text formats that carry a BOM)

    ZIP-family files (DOCX/XLSX/EPUB/APK/...) all report as "zip".
    The extension-based classifier in `audit_corpus` still routes them
    to a structural parse when appropriate.
    """
    try:
        head = _read_head(path)
    except OSError:
        return None
    if not head:
        return None

    # Order matters where prefixes could collide.
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"BZh"):
        return "bzip2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"\x28\xb5\x2f\xfd"):
        return "zstd"
    if head.startswith(b"SQLite format 3\x00"):
        return "sqlite3"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"MZ"):
        return "pe"
    if head.startswith((b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")):
        return "mach-o"
    if head.startswith(b"\x00asm"):
        return "wasm"
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf8-bom"
    return None


def format_disagreement(path: Path, detected: Optional[str]) -> Optional[str]:
    """Return a short disagreement note if the extension implies a different format.

    Examples:
        - `.pdf` file whose head isn't `%PDF-`  → "extension .pdf but detected None"
        - `.png` file whose head is `%PDF-`     → "extension .png but detected pdf"
        - `.docx` file whose head is `%PDF-`    → "extension .docx but detected pdf"

    Returns `None` when the two agree or the extension isn't one we
    normally cross-check (there is no useful assertion about what a
    `.txt` file's magic bytes should be, for instance).
    """
    ext = path.suffix.lower()
    expected: dict[str, str] = {
        ".pdf": "pdf",
        ".png": "png",
        ".jpg": "jpeg", ".jpeg": "jpeg",
        ".gif": "gif",
        ".zip": "zip",
        ".docx": "zip", ".xlsx": "zip", ".pptx": "zip",
        ".epub": "zip", ".apk": "zip", ".jar": "zip",
        ".gz": "gzip", ".tgz": "gzip",
        ".bz2": "bzip2",
        ".xz": "xz",
        ".zst": "zstd",
        ".sqlite": "sqlite3", ".db": "sqlite3",
        ".exe": "pe", ".dll": "pe",
        ".wasm": "wasm",
    }
    exp = expected.get(ext)
    if exp is None:
        return None
    if detected == exp:
        return None
    return f"extension {ext} but detected {detected}"
