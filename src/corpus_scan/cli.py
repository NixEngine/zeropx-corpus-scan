"""Command-line entry point for corpus-scan."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .audit import audit_corpus, DEFAULT_TEXT_EXTENSIONS


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="corpus-scan",
        description=(
            "Byte-honest inventory of a document corpus. SHA-256 every "
            "file, structurally scan text formats, detect duplicates and "
            "representation groups. Writes INVENTORY.json. Read-only; "
            "nothing is imported or executed."
        ),
    )
    ap.add_argument("--root", required=True, help="Directory to inventory (non-recursive)")
    ap.add_argument("--out", required=True, help="Directory to write INVENTORY.json into")
    ap.add_argument(
        "--extensions",
        default=",".join(DEFAULT_TEXT_EXTENSIONS),
        help=(
            "Comma-separated list of file extensions to include "
            f"(default: {','.join(DEFAULT_TEXT_EXTENSIONS)})"
        ),
    )
    ap.add_argument(
        "--recursive", "-r",
        action="store_true",
        help=(
            "Recurse into subdirectories. Symlinks pointing outside --root "
            "are silently skipped."
        ),
    )
    ap.add_argument(
        "--detect-format",
        action="store_true",
        help=(
            "Read the first bytes of every file and detect its format from "
            "the magic signature (PDF, PNG, JPEG, ZIP-family, GZIP, XZ, "
            "SQLite, ELF, PE, WASM, ...). Files whose extension implies a "
            "different format are flagged. Also widens the default "
            "extension list to include common binary formats — use "
            "--extensions to override that widening."
        ),
    )
    ap.add_argument(
        "--ledger",
        type=Path,
        help="After scanning, append a receipt-chain event recording the "
             "inventory's SHA-256. Requires: pip install zeropx-corpus-scan[ledger].",
    )
    ap.add_argument(
        "--ledger-tag",
        help="Optional ledger_tag scope for --ledger appends",
    )
    ap.add_argument("--version", action="version", version=f"corpus-scan {__version__}")
    a = ap.parse_args(argv)

    root = Path(a.root)
    if not root.exists():
        print(f"error: --root does not exist: {root}", file=sys.stderr)
        return 2
    if not root.is_dir():
        print(f"error: --root is not a directory: {root}", file=sys.stderr)
        return 2

    # If the user didn't override --extensions and --detect-format is on,
    # let audit_corpus widen automatically to include binary formats.
    exts_arg: tuple[str, ...] | None
    if a.extensions == ",".join(DEFAULT_TEXT_EXTENSIONS):
        exts_arg = None  # trigger default (widening if detect_format)
    else:
        exts_arg = tuple(x.strip() for x in a.extensions.split(",") if x.strip())
    out_dir = Path(a.out)
    payload = audit_corpus(
        root=root,
        out=out_dir,
        extensions=exts_arg,
        recursive=a.recursive,
        detect_format_hint=a.detect_format,
    )
    result = dict(payload["summary"])
    if a.ledger is not None:
        try:
            from .ledger_integration import append_inventory_to_ledger
        except ImportError as e:
            print(f"error: {e}", file=sys.stderr)
            return 3
        try:
            ledger_entry = append_inventory_to_ledger(
                out_dir, a.ledger, tag=a.ledger_tag,
            )
            result["ledger_path"] = str(a.ledger.resolve())
            result["ledger_entry_sha256"] = ledger_entry["entry_sha256"]
            result["ledger_sequence"] = ledger_entry["sequence"]
        except Exception as e:  # noqa: BLE001
            print(f"error appending to ledger: {type(e).__name__}: {e}", file=sys.stderr)
            return 4
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
