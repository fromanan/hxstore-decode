"""Identify exact physical page copies without inferring record identity."""

from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from struct import unpack_from

from hxdecode.constants import PAGE_SIZE
from hxdecode.parser import HxStoreFile


def header_sparse_array_pages(store: HxStoreFile) -> tuple[int, int, int] | None:
    """Read candidate starts for the observed pair of 65,536-cell arrays."""
    header = store.page_data(0)
    if len(header) < 0x90 or header[0x60:0x68] != header[0x80:0x88]:
        return None
    first = unpack_from("<Q", header, 0x58)[0]
    second = unpack_from("<Q", header, 0x78)[0]
    size = 65536 * 5
    if first < PAGE_SIZE or first % PAGE_SIZE or second - first != size:
        return None
    if second + size > store.num_pages * PAGE_SIZE:
        return None
    return first // PAGE_SIZE, second // PAGE_SIZE, size // PAGE_SIZE


@dataclass(frozen=True, slots=True)
class SparseCellLayout:
    phase: int
    populated_cells: int
    empty_cells: int


@dataclass(frozen=True, slots=True)
class SparseCellDifferences:
    first_only: int
    second_only: int
    moved: int
    changed_trailing_byte: int


def sparse_cell_differences(first: bytes, second: bytes) -> SparseCellDifferences:
    """Compare already validated, aligned cells by their unique four-byte value."""
    def positions(payload):
        return {
            payload[i:i + 4]: (i // 5, payload[i + 4])
            for i in range(0, len(payload), 5) if payload[i + 4]
        }

    left, right = positions(first), positions(second)
    shared = left.keys() & right.keys()
    return SparseCellDifferences(
        len(left.keys() - right.keys()),
        len(right.keys() - left.keys()),
        sum(left[word][0] != right[word][0] for word in shared),
        sum(left[word][1] != right[word][1] for word in shared),
    )


def compare_sparse_cell_arrays(first: bytes, second: bytes) -> tuple[SparseCellLayout, int] | None:
    """Validate aligned arrays with equal occupancy and identical trailing bytes."""
    if len(first) != len(second) or len(first) % 5 or first[4::5] != second[4::5]:
        return None
    layout = inspect_sparse_cells(first)
    if layout is None or layout.phase != 0 or inspect_sparse_cells(second) != layout:
        return None
    changed = sum(first[i:i + 4] != second[i:i + 4] for i in range(0, len(first), 5))
    return layout, changed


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
