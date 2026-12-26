"""Deduplication and representation-group primitives.

`group_by_stem` collapses `foo.md`, `foo.jsonl`, `foo.json` into one
family; `exact_duplicates` finds byte-identical files (by SHA-256);
`choose_representation` picks a default 'semantic' file per family based
on a customizable priority (default: .md > .jsonl > .json > .csv > first).
"""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, Iterable, List, Sequence


DEFAULT_PRIORITY: Sequence[str] = (".md", ".jsonl", ".json", ".csv")


def group_by_stem(records: Iterable[Dict]) -> Dict[str, List[Dict]]:
    """Group records by `stem`. Records without a `stem` key are ignored."""
    out: Dict[str, List[Dict]] = defaultdict(list)
    for r in records:
        stem = r.get("stem")
        if stem is not None:
            out[str(stem)].append(r)
    return dict(out)


def exact_duplicates(records: Iterable[Dict]) -> List[Dict]:
    """Return SHA-256 groups where more than one file shares the same hash."""
    by_hash: Dict[str, List[Dict]] = defaultdict(list)
    for r in records:
        digest = r.get("sha256")
        if digest is not None:
            by_hash[str(digest)].append(r)
    return [
        {
            "sha256": digest,
            "files": [r.get("name", r.get("relative_path", "?")) for r in group],
            "bytes": group[0].get("bytes"),
        }
        for digest, group in sorted(by_hash.items())
        if len(group) > 1
    ]


def choose_representation(
    group: Sequence[Dict], priority: Sequence[str] = DEFAULT_PRIORITY
) -> Dict:
    """Given a stem-group, pick a semantic representative + list adjuncts.

    The returned dict has keys: semantic_representative, machine_adjuncts,
    basis (a one-line explanation of the choice made).

    `priority` is the extension preference order — first matching wins.
    If none match, the first record in `group` is the representative.
    """
    by_ext = {str(item.get("extension", "")): item for item in group}
    for ext in priority:
        if ext in by_ext:
            representative = by_ext[ext]
            adjuncts = [
                item.get("name", "?")
                for item in group
                if item.get("name") != representative.get("name")
            ]
            return {
                "semantic_representative": representative.get("name"),
                "machine_adjuncts": adjuncts,
                "basis": f"Extension {ext} selected by priority {list(priority)!r}.",
            }
    representative = group[0]
    return {
        "semantic_representative": representative.get("name"),
        "machine_adjuncts": [
            item.get("name", "?") for item in group[1:]
        ],
        "basis": "No priority match — first-listed record selected.",
    }
