"""Optional integration with `receipt-chain` for tamper-evident inventory logs.

Every `audit_corpus` run writes `INVENTORY.json`. This module appends
ONE event per inventory into a receipt-chain ledger so that a
reviewer can prove months later exactly which corpus inventories were
run, when, at which root, and what SHA-256 the inventory file had at
the moment it was written.

The dependency is optional. Install with:

    pip install zeropx-corpus-scan[ledger]

which pulls in `receipt-chain>=0.2`. Without that extra, importing
this module raises `ImportError` with a hint.

## Event shape

Every inventory appends this event to the ledger:

    {
        "event_id":         "corpus-inventory-<sha256[:16]>-<epoch>",
        "observed_at_utc":  <ISO-8601 derived from started_epoch>,
        "kind":             "corpus-scan-inventory",
        "tool":             "corpus-scan",
        "tool_version":     "0.3.0",
        "root":             <the --root scanned>,
        "out":              <the --out that received INVENTORY.json>,
        "file_count":       <int>,
        "total_bytes":      <int>,
        "recursive":        <bool>,
        "detect_format":    <bool>,
        "extensions_included": <list of strings>,
        "inventory_sha256": <64-hex of INVENTORY.json>,
        "receipt_sha256":   <auto by receipt-chain>,
    }

The event is idempotent per inventory-file — re-appending the same
INVENTORY.json produces the same `event_id` and `receipt_sha256`.

## Why this exists

An auditor's toolkit that produces inventories but not tamper-evident
records of *when the inventory was taken* is telling only half the
story. This module closes that loop. Composed with
`gguf_inspect.ledger_integration` and
`receipt_chain.summary.poseidon2_batch_summary`, you get an end-to-end
pipeline: every scan → ledger → Merkle root → external anchor.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from . import __version__
from .core import sha256_file


def _iso_from_epoch(epoch: float) -> str:
    return datetime.fromtimestamp(float(epoch), tz=timezone.utc).isoformat()


def append_inventory_to_ledger(
    inventory_out_dir: Path,
    ledger_path: Path,
    tag: str | None = None,
    extras: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Append a corpus-scan inventory record as a receipt-chain event.

    Reads `inventory_out_dir/INVENTORY.json` for the corpus metadata,
    computes its SHA-256, and calls `receipt_chain.append_event`. The
    event is scoped by `tag` if given. `extras` is merged verbatim into
    the event (useful for reviewer name, batch id, matter number, etc.).

    Returns the appended entry dict.
    """
    try:
        from receipt_chain import append_event
    except ImportError as exc:  # noqa: F841
        raise ImportError(
            "receipt-chain is required for the ledger integration. "
            "Install with: pip install zeropx-corpus-scan[ledger]"
        ) from exc

    inventory_out_dir = Path(inventory_out_dir).resolve()
    ledger_path = Path(ledger_path).resolve()

    inventory_path = inventory_out_dir / "INVENTORY.json"
    if not inventory_path.exists():
        raise FileNotFoundError(
            f"INVENTORY.json not found in {inventory_out_dir} — "
            "was this an audit_corpus output?"
        )
    payload = json.loads(inventory_path.read_text(encoding="utf-8"))

    started_epoch = payload.get("started_epoch")
    if started_epoch is None:
        raise ValueError("INVENTORY.json missing 'started_epoch'")
    observed_at_utc = _iso_from_epoch(started_epoch)

    inventory_hash = sha256_file(inventory_path)
    summary_block = payload.get("summary", {}) or {}

    event: dict[str, Any] = {
        "event_id": f"corpus-inventory-{inventory_hash[:16]}-{observed_at_utc}",
        "observed_at_utc": observed_at_utc,
        "kind": "corpus-scan-inventory",
        "tool": "corpus-scan",
        "tool_version": __version__,
        "root": payload.get("root"),
        "out": str(inventory_out_dir),
        "file_count": summary_block.get("file_count"),
        "total_bytes": summary_block.get("total_bytes"),
        "recursive": bool(payload.get("recursive", False)),
        "detect_format": bool(payload.get("detect_format", False)),
        "extensions_included": payload.get("extensions_included"),
        "inventory_sha256": inventory_hash,
    }
    if summary_block.get("exact_duplicate_groups") is not None:
        event["exact_duplicate_groups"] = summary_block["exact_duplicate_groups"]
    if summary_block.get("format_disagreement_count") is not None:
        event["format_disagreement_count"] = summary_block["format_disagreement_count"]

    if extras:
        for k, v in dict(extras).items():
            event[k] = v

    return append_event(ledger_path, event, tag=tag)
