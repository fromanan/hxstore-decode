"""Corroborate Cola index entry addresses against independently decoded targets."""

from collections import defaultdict
from dataclasses import dataclass, field
import struct
from typing import Iterable, Iterator

from hxdecode.cola_index import IndexNode
from hxdecode.constants import PAGE_SIZE, SLOT_HEADER_SIZE, SLOT_SIZE
from hxdecode.decompress import decode_store_record, slot_decode_failure
from hxdecode.parser import HxStoreFile


# The observed address entries use compressed payload length plus this
# adjustment for both primary record slots and independent LZ4 blobs.
INDEX_LENGTH_ADJUSTMENT = 40
MAX_INDEXED_SLOT_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class IndexedSlotEvidence:
    source_offset: int
    indexed_span_bytes: int
    record_id: int
    record_format: int
    decode_status: str
    declared_payload_bytes: int
    failure_reason: str | None
    compressed_bytes_remaining: int | None
    payload: bytes = field(repr=False)


def read_indexed_slot_evidence(
    store: HxStoreFile, offset: int, indexed_size: int, record_id: int,
) -> IndexedSlotEvidence | None:
    """Decode a bounded index-addressed slot without relying on its page class."""
    if (offset <= 0 or offset % SLOT_SIZE or record_id <= 0
            or not INDEX_LENGTH_ADJUSTMENT < indexed_size <= MAX_INDEXED_SLOT_BYTES
            or offset + indexed_size - INDEX_LENGTH_ADJUSTMENT + SLOT_HEADER_SIZE > store.file_size):
        return None
    page, within = divmod(offset, PAGE_SIZE)
    header = store.read_slot_header(page, within // SLOT_SIZE)
    if header.size_a + INDEX_LENGTH_ADJUSTMENT != indexed_size or header.size_b > MAX_INDEXED_SLOT_BYTES:
        return None
    record = store.read_record(page, within // SLOT_SIZE)
    if record is None or len(record.raw_data) < 12:
        return None
    try:
        decoded_id, payload, status = decode_store_record(store, record)
    except (ValueError, IndexError, struct.error, RuntimeError):
        return None
    if decoded_id != record_id or not payload:
        return None
    record_format = struct.unpack_from("<I", record.raw_data, 8)[0]
    failure, remaining = slot_decode_failure(record) if status == "length_mismatch" else (None, None)
    return IndexedSlotEvidence(
        offset, indexed_size, record_id, record_format, status, max(0, header.size_b - 8),
        failure, remaining, payload,
    )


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


@dataclass(frozen=True, slots=True)
class IndexRejection:
    node_offset: int
    entry_number: int
    reason: str
    target: IndexTarget | None


def iter_verified_index_links(
    nodes: Iterable[IndexNode], targets: Iterable[IndexTarget]
) -> Iterator[IndexLink]:
    """Match slot addresses and lengths, and check self IDs when available.

    A match does not identify a live node, establish index-root traversal,
    or assign a target to a different object.
    """
    for check in iter_index_entry_checks(nodes, targets):
        if isinstance(check, IndexLink):
            yield check


def iter_index_entry_checks(
    nodes: Iterable[IndexNode], targets: Iterable[IndexTarget]
) -> Iterator[IndexLink | IndexRejection]:
    """Report one direct link or the first failed criterion per physical index entry."""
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
            offset = entry.key * SLOT_SIZE
            target = addresses.get(offset)
            if offset not in addresses:
                reason = "address_not_decoded"
            elif target is None:
                reason = "conflicting_targets"
            elif entry.size_word_a != target.compressed_bytes + INDEX_LENGTH_ADJUSTMENT:
                reason = "compressed_size_mismatch"
            elif not entry.size_word_b:
                reason = "missing_index_record_id"
            elif target.record_id is not None and target.record_id != entry.size_word_b:
                reason = "record_id_mismatch"
            else:
                basis = "address_size_and_record_id" if target.record_id is not None else "address_and_size"
                yield IndexLink(node.file_offset, entry_number, target, entry.size_word_b, basis)
                continue
            yield IndexRejection(node.file_offset, entry_number, reason, target)


@dataclass(frozen=True, slots=True)
class IndexAlternateTarget:
    node_offset: int
    entry_number: int
    witness: IndexLink


@dataclass(frozen=True, slots=True)
class IndexTargetCandidates:
    node_offset: int
    entry_number: int
    candidate_count: int
    unique_alternate: IndexTarget | None


def iter_index_target_candidates(
    nodes: Iterable[IndexNode], rejected: set[tuple[int, int]], decoded_targets: Iterable[IndexTarget],
) -> Iterator[IndexTargetCandidates]:
    """Inventory exact ID-and-size candidates without treating them as direct links."""
    by_signature = defaultdict(set)
    for target in decoded_targets:
        if target.record_id and target.compressed_bytes > 0 and target.file_offset > 0 and target.file_offset % SLOT_SIZE == 0:
            by_signature[target.record_id, target.compressed_bytes + INDEX_LENGTH_ADJUSTMENT].add(target)
    for node in nodes:
        for number, entry in enumerate(node.entries):
            if (node.file_offset, number) not in rejected:
                continue
            candidates = by_signature.get((entry.size_word_b, entry.size_word_a))
            if not candidates:
                continue
            unique = next(iter(candidates)) if len(candidates) == 1 else None
            if unique is not None and unique.file_offset == entry.key * SLOT_SIZE:
                unique = None
            yield IndexTargetCandidates(node.file_offset, number, len(candidates), unique)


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
