# Changelog

## 0.4.0 — 2026-08-17

- New `ledger_integration` module (optional, requires `receipt-chain`):
  cross-package composition that appends every inventory's SHA-256 to
  an append-only tamper-evident ledger. Ships with a `[ledger]`
  extras_require so corpus-scan's default install stays zero-dep.
- `append_inventory_to_ledger(out_dir, ledger, tag, extras)` reads
  `INVENTORY.json`, computes its SHA-256, and calls
  `receipt_chain.append_event`. Event is idempotent per inventory file.
- CLI: new `--ledger PATH [--ledger-tag TAG]` flags. Auto-appended
  after a successful scan; result JSON gains `ledger_path`,
  `ledger_entry_sha256`, `ledger_sequence`.
- 6 new tests (`test_ledger_integration.py`) covering: entry creation,
  chain-linked two-inventory append, per-inventory idempotency, extras
  merge, recursive+detect-format flag propagation, missing-INVENTORY
  error. Full suite: 50 passing + 1 conditionally skipped (was 44).
- Fills the quartet: gguf-inspect[ledger] and corpus-scan[ledger]
  now share the same pattern, both feeding a receipt-chain, whose
  entries can be batch-committed via poseidon2-goldilocks Merkle root
  through `receipt-chain[poseidon2]`. End-to-end compliance pipeline.

## 0.3.0 — 2026-08-17

- New `format_detect` module: `detect_format(path)` reads the first
  32 bytes and returns a short lowercase tag (`"pdf"`, `"png"`,
  `"jpeg"`, `"gif"`, `"zip"`, `"gzip"`, `"bzip2"`, `"xz"`, `"zstd"`,
  `"sqlite3"`, `"elf"`, `"pe"`, `"mach-o"`, `"wasm"`, `"utf8-bom"`) or
  `None` for unrecognised heads. Zero dependencies, no `libmagic`
  binding, no external table.
- `format_disagreement(path, detected)` returns a short note when the
  extension implies a different format than the magic bytes indicate
  (e.g. `.png` file whose head is `%PDF-` reports "extension .png but
  detected pdf"). Useful for catching renamed executables, mislabelled
  attachments, and simple content-type spoofing in a corpus.
- `audit_corpus` gains `detect_format_hint=False|True`; CLI adds
  `--detect-format`. When enabled, each file gets a `format_detected`
  field and (when the extension disagrees) a `format_disagreement`
  field. Summary block gains `format_disagreement_count`.
- With `--detect-format`, the default extension list is automatically
  widened to include common binary formats (PDF, ZIP-family, images,
  archives, executables). Pass `--extensions` explicitly to override.
- Public API adds `detect_format`, `format_disagreement`.
- 21 new tests (`test_format_detect.py`): every recognised format
  tag, empty file, unknown magic, disagreement detection, agreement
  no-op, integration with `audit_corpus` (widening, explicit override,
  disagreement flag propagation into summary). Full suite: 44
  passing + 1 conditionally skipped.

## 0.2.0 — 2026-08-17

- `audit_corpus` gains `recursive=False|True` parameter; CLI adds
  `--recursive`/`-r`. Default remains single-directory (backward
  compatible with v0.1 invocations).
- Symlink-escape guard: any file symlink whose resolved target lands
  outside `--root` is silently skipped rather than silently included
  in the inventory. Prevents accidental escape into `~/`, `/`, or a
  mounted tree when a symlink was placed inside the corpus.
- Output payload gains a top-level `recursive` boolean so consumers
  can tell without inspecting the walk shape.
- 5 new tests (`test_recursive.py`): non-recursive default, recursive
  descent with correct relative paths, extension filtering across
  subdirs, stem-grouping across subdirs, empty tree, symlink escape
  (skipped on Windows without developer mode; set
  `CORPUS_SCAN_SYMLINK_TEST=1` to force). Full suite 23 passing, 1
  conditionally skipped.

## 0.1.0 — 2026-08-17

Initial public release.

- Byte-honest single-file scanners: SHA-256 streaming hash, LF/NUL/high-byte
  counters, strict UTF-8 validation, longest-physical-line, structural
  parses for Markdown (heading tree, fence markers, table candidates),
  JSON (bounded-prefix key surface), JSONL (first-record schema), CSV
  (row shape).
- Deduplication primitives: `group_by_stem`, `exact_duplicates`,
  `choose_representation` with a customizable extension priority.
- `partition_pdf_pages`: deterministic 1-indexed page-range chunking
  for large PDFs, doctest-verified.
- `audit_corpus` walker composing all of the above into a single
  `INVENTORY.json` per invocation, ready for downstream review or
  audit-trail storage.
- CLI: `corpus-scan --root DIR --out DIR [--extensions .md,.txt,...]`.
- 18 tests covering byte scan (LF, UTF-8, NUL), Markdown heading &
  fence extraction, JSON prefix keys, JSONL parse pass/fail, CSV shape,
  SHA-256 correctness, dedup groups, representation priority
  fall-through, PDF partition edge cases.
- MIT license, Python 3.10+, zero runtime dependencies.
