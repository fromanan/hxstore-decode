"""Corroborate Cola index entry addresses against independently decoded targets."""

from dataclasses import dataclass
from typing import Iterable, Iterator

from hxdecode.cola_index import IndexNode
from hxdecode.constants import SLOT_SIZE


# The observed address entries use compressed payload length plus this
# adjustment for both primary record slots and independent LZ4 blobs.
INDEX_LENGTH_ADJUSTMENT = 40


@dataclass(frozen=True, slots=True)
class IndexTarget:
    file_offset: int
    kind: str
    compressed_bytes: int
    record_id: int | None


@dataclass(frozen=True, slots=True)
class IndexLink:
    node_offset: int
    entry_number: int
    target: IndexTarget
    index_record_id: int
    verification: str


def iter_verified_index_links(
    nodes: Iterable[IndexNode], targets: Iterable[IndexTarget]
) -> Iterator[IndexLink]:
    """Match slot addresses and lengths, and check self IDs when available.

    A match does not identify a live node, establish index-root traversal,
    or assign a target to a different object.
    """
    addresses: dict[int, IndexTarget | None] = {}
    for target in targets:
        offset = target.file_offset
        if offset <= 0 or offset % SLOT_SIZE or target.compressed_bytes <= 0:
            continue
        if offset not in addresses:
            addresses[offset] = target
        elif addresses[offset] != target:
            addresses[offset] = None

    for node in nodes:
        for entry_number, entry in enumerate(node.entries):
            target = addresses.get(entry.key * SLOT_SIZE)
            if (
                target is None
                or entry.size_word_a != target.compressed_bytes + INDEX_LENGTH_ADJUSTMENT
                or not entry.size_word_b
                or (target.record_id is not None and target.record_id != entry.size_word_b)
            ):
                continue
            basis = "address_size_and_record_id" if target.record_id is not None else "address_and_size"
            yield IndexLink(node.file_offset, entry_number, target, entry.size_word_b, basis)
