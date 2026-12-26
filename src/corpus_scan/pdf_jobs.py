"""Deterministic page-range partitioning for large PDFs.

Given a total page count and a chunk size, produces a list of
(page_start, page_end, page_count) tuples. Used for splitting a very
long PDF into parallel-safe read jobs — the caller decides how to run
each range (Poppler pdftotext, OCR, LLM, etc.).
"""

from __future__ import annotations

from typing import List, Tuple


def partition_pdf_pages(
    page_count: int, chunk_size: int = 100
) -> List[Tuple[int, int, int]]:
    """Split `page_count` pages into 1-indexed inclusive chunks of `chunk_size`.

    Returns a list of `(page_start, page_end, pages_in_chunk)` tuples,
    covering exactly `1..=page_count` with no gaps or overlaps. Empty
    input yields an empty list.

    >>> partition_pdf_pages(250, chunk_size=100)
    [(1, 100, 100), (101, 200, 100), (201, 250, 50)]
    >>> partition_pdf_pages(0)
    []
    >>> partition_pdf_pages(50, chunk_size=100)
    [(1, 50, 50)]
    """
    if page_count <= 0:
        return []
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    out: List[Tuple[int, int, int]] = []
    start = 1
    while start <= page_count:
        end = min(start + chunk_size - 1, page_count)
        out.append((start, end, end - start + 1))
        start = end + 1
    return out
