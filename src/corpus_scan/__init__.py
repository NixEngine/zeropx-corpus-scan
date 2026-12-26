"""corpus-scan — byte-honest inventory of a document corpus.

Primitives:

- `scan_bytes(path)` — SHA-256, size, line-count, LF/NUL/high-byte
  counters, strict UTF-8 validation, longest physical line.
- `scan_markdown(path)` — heading tree, fence markers, table candidates.
- `scan_json_prefix(path)` — likely top-level keys from a bounded prefix.
- `scan_csv(path)` — row count, header, distinct row widths.
- `partition_pdf_pages(page_count, chunk_size)` — deterministic job
  partition for large PDFs.
- `detect_format(path)` — magic-byte format tag (pdf, png, zip, ...).
- `format_disagreement(path, tag)` — extension vs. detected mismatch note.
- `audit_corpus(root, out, ...)` — walk a tree, emit inventory +
  duplicate report + JSON representation-group summary. Optionally
  runs `detect_format` on every file.

Everything is read-only. Nothing is imported, executed, decoded past
what the format demands, or sent anywhere.
"""

__version__ = "0.4.0"

from .core import (
    scan_bytes,
    scan_markdown,
    scan_json_prefix,
    scan_csv,
    scan_jsonl_first,
    sha256_file,
)
from .dedup import group_by_stem, exact_duplicates, choose_representation
from .pdf_jobs import partition_pdf_pages
from .format_detect import detect_format, format_disagreement
from .audit import audit_corpus

__all__ = [
    "scan_bytes",
    "scan_markdown",
    "scan_json_prefix",
    "scan_csv",
    "scan_jsonl_first",
    "sha256_file",
    "group_by_stem",
    "exact_duplicates",
    "choose_representation",
    "partition_pdf_pages",
    "detect_format",
    "format_disagreement",
    "audit_corpus",
    "__version__",
]
