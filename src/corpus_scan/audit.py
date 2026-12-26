"""End-to-end walker: scan every file in a tree and write an inventory.

`audit_corpus` is the CLI-facing entry point. It composes the primitives
in `core`, `dedup`, and `pdf_jobs` into a single JSON deliverable
suitable for downstream review, e-discovery import, or audit-trail
storage.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .core import (
    scan_bytes,
    scan_markdown,
    scan_json_prefix,
    scan_csv,
    scan_jsonl_first,
)
from .dedup import group_by_stem, exact_duplicates, choose_representation
from .format_detect import detect_format, format_disagreement

DEFAULT_TEXT_EXTENSIONS = (".md", ".json", ".jsonl", ".csv", ".txt")

# Widening the walk to include common binary formats when
# `--detect-format`/detect_format=True is set. The extension list is
# additive over `DEFAULT_TEXT_EXTENSIONS`.
DEFAULT_BINARY_EXTENSIONS = (
    ".pdf", ".png", ".jpg", ".jpeg", ".gif",
    ".zip", ".docx", ".xlsx", ".pptx", ".epub", ".apk", ".jar",
    ".gz", ".tgz", ".bz2", ".xz", ".zst",
    ".sqlite", ".db",
    ".exe", ".dll", ".wasm",
)


def audit_corpus(
    root: Path,
    out: Path,
    extensions: Sequence[str] | None = None,
    schema_name: str = "corpus_scan.inventory.v1",
    recursive: bool = False,
    detect_format_hint: bool = False,
) -> Dict[str, Any]:
    """Walk `root`, scan matching files, write JSON.

    `extensions` defaults to `.md .json .jsonl .csv .txt` (see
    `DEFAULT_TEXT_EXTENSIONS`). Only files with a matching lowercase
    suffix are considered. Every matching file gets a full `scan_bytes`;
    text-format files that pass strict UTF-8 additionally get a
    format-specific structural scan.

    `recursive=False` (default): scan only the top level of `root`.
    `recursive=True`: descend into all subdirectories via `rglob`. Symlinks
    are followed only if the resolved target is under `root` — this
    prevents accidental escape into `/`, `~/`, or another mounted tree
    when a symlink was placed inside the corpus.

    `detect_format_hint=False` (default): do not read magic bytes.
    `detect_format_hint=True`: run `detect_format(path)` on every
    included file and record the tag under `format_detected` in the
    record; if the extension implies a different format, also record
    the disagreement note under `format_disagreement`. Also widens the
    default extension list to include common binary formats (PDF,
    ZIP-family, images, archives, executables) — call sites that want
    text-only behaviour should pass an explicit `extensions=` list.

    Output: `<out>/INVENTORY.json` and a printed summary on stdout.
    Each record gets a `relative_path` computed against `root`.

    Returns the summary dict written to disk.
    """
    root = Path(root).resolve()
    out = Path(out).resolve()
    if extensions is not None:
        exts = tuple(x.lower() for x in extensions)
    elif detect_format_hint:
        exts = tuple(x.lower() for x in (DEFAULT_TEXT_EXTENSIONS + DEFAULT_BINARY_EXTENSIONS))
    else:
        exts = tuple(x.lower() for x in DEFAULT_TEXT_EXTENSIONS)
    out.mkdir(parents=True, exist_ok=True)

    if recursive:
        candidates = (p for p in root.rglob("*") if p.is_file())
    else:
        candidates = (p for p in root.iterdir() if p.is_file())

    filtered: List[Path] = []
    for p in candidates:
        if p.suffix.lower() not in exts:
            continue
        # Symlink-escape guard: resolve and check containment before walking.
        # A file symlink pointing outside `root` is skipped rather than
        # silently included in the inventory as if it belonged there.
        try:
            resolved = p.resolve()
            resolved.relative_to(root)
        except (OSError, ValueError):
            continue
        filtered.append(p)
    files = sorted(filtered)

    records: List[Dict[str, Any]] = []
    for index, path in enumerate(files, 1):
        record: Dict[str, Any] = {
            "index": index,
            "name": path.name,
            "stem": path.stem,
            "extension": path.suffix.lower(),
            "relative_path": path.relative_to(root).as_posix(),
        }
        record.update(scan_bytes(path))
        if record["utf8_strict_valid"]:
            ext = path.suffix.lower()
            if ext == ".md":
                record["semantic_structure"] = scan_markdown(path)
            elif ext == ".jsonl":
                record["machine_structure"] = scan_jsonl_first(path)
            elif ext == ".json":
                record["machine_structure"] = scan_json_prefix(path)
            elif ext == ".csv":
                record["machine_structure"] = scan_csv(path)
        if detect_format_hint:
            detected = detect_format(path)
            record["format_detected"] = detected
            note = format_disagreement(path, detected)
            if note is not None:
                record["format_disagreement"] = note
        records.append(record)

    stem_groups = group_by_stem(records)
    representation_groups = [
        {"stem": stem, "files": [r["name"] for r in group], **choose_representation(group)}
        for stem, group in sorted(stem_groups.items())
    ]
    duplicates = exact_duplicates(records)

    summary_block: Dict[str, Any] = {
        "file_count": len(records),
        "total_bytes": sum(int(r.get("bytes", 0)) for r in records),
        "strict_utf8_files": sum(bool(r.get("utf8_strict_valid")) for r in records),
        "exact_duplicate_groups": len(duplicates),
        "representation_group_count": len(representation_groups),
    }
    if detect_format_hint:
        summary_block["format_disagreement_count"] = sum(
            1 for r in records if "format_disagreement" in r
        )

    payload = {
        "schema": schema_name,
        "tool": "corpus-scan",
        "root": str(root),
        "extensions_included": list(exts),
        "recursive": bool(recursive),
        "detect_format": bool(detect_format_hint),
        "started_epoch": time.time(),
        "summary": summary_block,
        "files": records,
        "representation_groups": representation_groups,
        "exact_duplicates": duplicates,
    }

    (out / "INVENTORY.json").write_text(
        json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return payload
