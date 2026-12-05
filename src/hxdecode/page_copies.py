"""Identify exact physical page copies without inferring record identity."""

from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from hxdecode.constants import PAGE_SIZE


@dataclass(frozen=True, slots=True)
class SparseCellLayout:
    phase: int
    populated_cells: int
    empty_cells: int


def inspect_sparse_cells(payload: bytes) -> SparseCellLayout | None:
    """Recognize the repeated five-byte layout without assigning field semantics."""
    matches = []
    for phase in range(5):
        end = len(payload) - (len(payload) - phase) % 5
        if any(payload[phase + 3:end:5]):
            continue
        words = set()
        empty = 0
        for offset in range(phase, end, 5):
            word = payload[offset:offset + 4]
            tail = payload[offset + 4]
            populated = word != b"\0\0\0\0"
            if populated != bool(tail) or word in words:
                break
            if populated:
                words.add(word)
            else:
                empty += 1
        else:
            if len(words) >= 32 and empty:
                matches.append(SparseCellLayout(phase, len(words), empty))
    return matches[0] if len(matches) == 1 else None


def iter_repeated_page_runs(pages: Iterable[tuple[int, bytes]]) -> Iterator[tuple[int, int, int]]:
    """Yield disjoint runs of at least two pages with exactly two copies per page."""
    copies = defaultdict(list)
    for page, payload in pages:
        if page >= 0 and len(payload) == PAGE_SIZE and any(payload):
            copies[payload].append(page)

    pairs = {tuple(sorted(matches)) for matches in copies.values() if len(matches) == 2}
    for first, second in sorted(pairs):
        if (first - 1, second - 1) in pairs:
            continue
        length = 1
        while first + length < second and (first + length, second + length) in pairs:
            length += 1
        if length > 1:
            yield first, second, length
