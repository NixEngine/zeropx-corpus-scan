"""Byte-honest single-file scanners.

Each `scan_*` opens the file once, streams it in bounded-memory chunks,
and returns a plain dict of observable facts. No `str(path)` gymnastics,
no format-specific assumptions beyond what the extension asks for.
"""

from __future__ import annotations

import codecs
import csv
import hashlib
import io
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

CHUNK_SIZE = 1024 * 1024
JSON_PREFIX_MAX_BYTES = 256 * 1024
HEADING_RE = re.compile(r"^(#{1,6})[ \t]+(.*\S)[ \t]*$")


def sha256_file(path: Path) -> str:
    """Streaming SHA-256, bounded memory."""
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def scan_bytes(path: Path) -> Dict[str, Any]:
    """Return byte-level facts about a file without decoding it.

    Fields: bytes, sha256, line_count_binary_lf, lf_count,
    max_line_bytes, nul_bytes, high_bytes, utf8_strict_valid, utf8_error.

    `utf8_strict_valid` runs an incremental strict decoder across the
    stream — a UnicodeDecodeError anywhere flips it to False and records
    the chunk-relative offset. Suitable for text/binary discrimination
    on unknown corpora.
    """
    digest = hashlib.sha256()
    size = 0
    newline_count = 0
    current_line = 0
    max_line_bytes = 0
    nul_bytes = 0
    high_bytes = 0
    last_byte: Optional[int] = None
    utf8_valid = True
    utf8_error: Optional[str] = None
    decoder = codecs.getincrementaldecoder("utf-8")("strict")

    with path.open("rb") as stream:
        while True:
            chunk = stream.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
            nul_bytes += chunk.count(0)
            high_bytes += sum(value >= 0x80 for value in chunk)
            newline_count += chunk.count(b"\n")
            parts = chunk.split(b"\n")
            if len(parts) == 1:
                current_line += len(chunk)
            else:
                max_line_bytes = max(max_line_bytes, current_line + len(parts[0]))
                if len(parts) > 2:
                    max_line_bytes = max(max_line_bytes, max(map(len, parts[1:-1])))
                current_line = len(parts[-1])
            last_byte = chunk[-1]
            if utf8_valid:
                try:
                    decoder.decode(chunk, final=False)
                except UnicodeDecodeError as exc:
                    utf8_valid = False
                    utf8_error = f"chunk-relative bytes {exc.start}:{exc.end}: {exc.reason}"
        if utf8_valid:
            try:
                decoder.decode(b"", final=True)
            except UnicodeDecodeError as exc:
                utf8_valid = False
                utf8_error = f"final bytes {exc.start}:{exc.end}: {exc.reason}"

    max_line_bytes = max(max_line_bytes, current_line)
    line_count = newline_count + (1 if size and last_byte != 0x0A else 0)
    return {
        "bytes": size,
        "sha256": digest.hexdigest(),
        "line_count_binary_lf": line_count,
        "lf_count": newline_count,
        "max_line_bytes": max_line_bytes,
        "nul_bytes": nul_bytes,
        "high_bytes": high_bytes,
        "utf8_strict_valid": utf8_valid,
        "utf8_error": utf8_error,
    }


def scan_markdown(path: Path) -> Dict[str, Any]:
    """Enumerate headings, fence markers, and table-candidate lines.

    Returns: line_count_text, nonempty_lines, heading_counts (dict
    "1".."6"), heading_total, headings (list of {line, level, text}),
    fence_markers, table_candidate_lines.

    Table-candidate = line that both starts and ends with `|`. Real
    validation of table shape is out of scope; this is a proxy count.
    """
    heading_counts: Dict[str, int] = {str(level): 0 for level in range(1, 7)}
    headings: List[Dict[str, Any]] = []
    fence_markers = 0
    table_candidate_lines = 0
    nonempty_lines = 0
    line_count = 0
    with path.open("r", encoding="utf-8", errors="strict", newline="") as stream:
        for line_count, raw_line in enumerate(stream, 1):
            line = raw_line.rstrip("\r\n")
            if line.strip():
                nonempty_lines += 1
            match = HEADING_RE.match(line)
            if match:
                level = len(match.group(1))
                heading_counts[str(level)] += 1
                headings.append({"line": line_count, "level": level, "text": match.group(2)})
            stripped = line.lstrip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                fence_markers += 1
            if stripped.startswith("|") and stripped.endswith("|"):
                table_candidate_lines += 1
    return {
        "line_count_text": line_count,
        "nonempty_lines": nonempty_lines,
        "heading_counts": heading_counts,
        "heading_total": len(headings),
        "headings": headings,
        "fence_markers": fence_markers,
        "table_candidate_lines": table_candidate_lines,
    }


def scan_json_prefix(path: Path, max_bytes: int = JSON_PREFIX_MAX_BYTES) -> Dict[str, Any]:
    """Read the first `max_bytes` and enumerate quoted top-level-key candidates.

    Regex-based, deliberately not JSON-parse-based: for a huge JSON blob
    you often want a fast key-surface preview without loading the whole
    thing.
    """
    with path.open("rb") as stream:
        prefix = stream.read(max_bytes)
    text = prefix.decode("utf-8", errors="replace")
    keys = sorted(set(re.findall(r'"([^"\\]{1,80})"\s*:', text)))
    return {"prefix_bytes_examined": len(prefix), "prefix_key_candidates": keys[:256]}


def scan_jsonl_first(path: Path) -> Dict[str, Any]:
    """Return facts about the FIRST record of a JSON-lines file only.

    Cheap smoke-test to classify a JSONL corpus by its schema shape
    without streaming every record.
    """
    with path.open("r", encoding="utf-8", errors="strict", newline="") as stream:
        first = stream.readline()
    result: Dict[str, Any] = {"first_record_bytes": len(first.encode("utf-8"))}
    try:
        record = json.loads(first)
    except (ValueError, TypeError) as exc:
        result["first_record_parse"] = "INVALID"
        result["first_record_error"] = type(exc).__name__
        return result
    result["first_record_parse"] = "PASS"
    if isinstance(record, dict):
        result["first_record_type"] = record.get("record_type")
        result["first_record_keys"] = sorted(record)
    else:
        result["first_record_type"] = None
        result["first_record_keys"] = []
    return result


def scan_csv(path: Path) -> Dict[str, Any]:
    """Return row count, header, and set of distinct row widths for a CSV.

    Reads the whole file into memory — appropriate for typical audit /
    manifest CSVs, not for multi-GB row streams.
    """
    with path.open("r", encoding="utf-8-sig", errors="strict", newline="") as stream:
        reader = csv.reader(stream)
        rows = list(reader)
    return {
        "csv_rows": len(rows),
        "csv_header": rows[0] if rows else [],
        "csv_widths": sorted(set(map(len, rows))),
    }
