"""Identify exact physical page copies without inferring record identity."""

from collections import defaultdict
from collections.abc import Iterable, Iterator

from hxdecode.constants import PAGE_SIZE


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
