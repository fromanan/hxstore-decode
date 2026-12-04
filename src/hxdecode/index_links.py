"""Corroborate Cola index entry addresses against independently decoded targets."""

from collections import defaultdict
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


@dataclass(frozen=True, slots=True)
class IndexAlternateTarget:
    node_offset: int
    entry_number: int
    witness: IndexLink


def iter_index_alternate_targets(
    nodes: Iterable[IndexNode], links: Iterable[IndexLink],
) -> Iterator[IndexAlternateTarget]:
    """Find one alternate address using a corroborated embedded ID and exact size."""
    matched = set()
    by_signature = defaultdict(dict)
    for link in links:
        matched.add((link.node_offset, link.entry_number))
        if link.verification == "address_size_and_record_id":
            signature = link.index_record_id, link.target.compressed_bytes + INDEX_LENGTH_ADJUSTMENT
            by_signature[signature].setdefault(link.target.file_offset, link)

    for node in nodes:
        for number, entry in enumerate(node.entries):
            if (node.file_offset, number) in matched:
                continue
            alternatives = by_signature.get((entry.size_word_b, entry.size_word_a), {})
            if len(alternatives) != 1:
                continue
            witness = next(iter(alternatives.values()))
            if witness.target.file_offset != entry.key * SLOT_SIZE:
                yield IndexAlternateTarget(node.file_offset, number, witness)
