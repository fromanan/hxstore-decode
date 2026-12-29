"""Decode independently verified LZ4 blob blocks in a read-only HxStore snapshot."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import struct
from typing import Iterator

from lz4.block import LZ4BlockError, decompress

from hxdecode.constants import DATA_PAGE_TYPE, PAGE_SIZE, SLOT_SIZE
from hxdecode.decompress import _lz4_block_decompress_lenient
from hxdecode.extract import extract_utf16le_strings
from hxdecode.mixed import decode_small_metadata_reference
from hxdecode.parser import HxStoreFile, PageType


_BLOB_HEADER_SIZE = 0x28
_BLOB_FLAGS = 8
_LZ4_TYPE = 4
DEFAULT_BLOB_LIMIT = 64 * 1024 * 1024


def shares_slot_header(store: HxStoreFile, offset: int, compressed_size: int, declared_size: int) -> bool:
    """Check whether an independently decoded blob also satisfies slot-header geometry."""
    if (offset < 0 or offset % SLOT_SIZE or compressed_size <= 0 or declared_size <= 0
            or offset + _BLOB_HEADER_SIZE + compressed_size > store.file_size):
        return False
    page, within = divmod(offset, PAGE_SIZE)
    header = store.read_slot_header(page, within // SLOT_SIZE)
    return (
        header.store_id == store.primary_store_id and header.type == DATA_PAGE_TYPE
        and header.size_a == compressed_size and header.size_b == declared_size
    )


@dataclass(frozen=True, slots=True)
class BlobDecode:
    """A slot-aligned candidate and its decode result."""

    offset: int
    compressed_size: int
    declared_size: int
    status: str
    payload: bytes | None = field(default=None, repr=False)
    first_non_blob_page: int | None = None
    overlap_has_declared_length: bool | None = None
    decoded_prefix_bytes: int | None = None
    failure_reason: str | None = None
    compressed_bytes_remaining: int | None = None
    prefix_record_id: int | None = None
    decoded_prefix: bytes | None = field(default=None, repr=False)


def iter_blob_decodes(
    store: HxStoreFile, *, max_payload_bytes: int = DEFAULT_BLOB_LIMIT
) -> Iterator[BlobDecode]:
    """Scan page and slot starts for type-4 headers.

    A payload is accepted only if it stays within blob pages and strict raw
    LZ4 decoding yields exactly the declared output size. Failed candidates
    remain visible without suppressing later slots.
    """
    if max_payload_bytes < 1:
        raise ValueError("max_payload_bytes must be positive")

    page_types = dict(store.iter_pages())
    partial_page = store.num_pages
    tail = store.page_data(partial_page)
    if tail:
        page_types[partial_page] = store.classify_page(partial_page) if len(tail) >= 20 else PageType.BLOB
    occupied_until = 0
    for page_number, page_type in page_types.items():
        if page_type != PageType.BLOB or (page_number + 1) * PAGE_SIZE <= occupied_until:
            continue
        page = store.page_data(page_number)
        for slot in range(0, len(page) - _BLOB_HEADER_SIZE + 1, SLOT_SIZE):
            offset = page_number * PAGE_SIZE + slot
            if offset < occupied_until:
                continue
            flags, compressed_size, declared_size, mode = struct.unpack_from("<IIII", page, slot + 16)
            if flags != _BLOB_FLAGS or mode != _LZ4_TYPE or compressed_size == 0 or declared_size == 0:
                continue

            if max(compressed_size, declared_size) > max_payload_bytes:
                yield BlobDecode(offset, compressed_size, declared_size, "size_limit")
                continue

            end = slot + _BLOB_HEADER_SIZE + compressed_size
            last_page = page_number + (end - 1) // PAGE_SIZE
            if page_number * PAGE_SIZE + end > store.file_size:
                yield BlobDecode(offset, compressed_size, declared_size, "outside_store")
                continue
            first_non_blob_page = next(
                (index for index in range(page_number + 1, last_page + 1)
                 if page_types[index] != PageType.BLOB),
                None,
            )

            start = slot + _BLOB_HEADER_SIZE
            if last_page == page_number:
                compressed = page[start:end]
            else:
                compressed = b"".join(
                    [page[start:]]
                    + [store.page_data(index) for index in range(page_number + 1, last_page)]
                    + [store.page_data(last_page)[:(end - 1) % PAGE_SIZE + 1]]
                )
            try:
                payload = decompress(compressed, uncompressed_size=declared_size)
            except LZ4BlockError:
                payload = None
            if first_non_blob_page is not None:
                yield BlobDecode(
                    offset, compressed_size, declared_size, "overlaps_non_blob",
                    first_non_blob_page=first_non_blob_page,
                    overlap_has_declared_length=payload is not None and len(payload) == declared_size,
                )
                continue
            if payload is None:
                prefix, consumed, error = _lz4_block_decompress_lenient(compressed, declared_size)
                reason = error.partition(":")[0] if error else (
                    "input_exhausted" if len(prefix) < declared_size else "strict_decode_rejected"
                )
                yield BlobDecode(
                    offset, compressed_size, declared_size, "invalid_lz4",
                    decoded_prefix_bytes=len(prefix), failure_reason=reason,
                    compressed_bytes_remaining=compressed_size - consumed,
                    prefix_record_id=decode_prefix_one_record_id(prefix) or decode_repeated_blob_record_id(prefix),
                    decoded_prefix=prefix,
                )
                continue
            if len(payload) != declared_size:
                yield BlobDecode(offset, compressed_size, declared_size, "length_mismatch")
                continue

            occupied_until = offset + _BLOB_HEADER_SIZE + compressed_size
            yield BlobDecode(offset, compressed_size, declared_size, "decoded", payload)


def decode_prefix_one_record_id(payload: bytes) -> int | None:
    """Read the embedded ID in either corroborated prefix-one metadata layout."""
    if payload.startswith(bytes.fromhex("01000000f001")) and payload[10:16] == bytes.fromhex("000000003700"):
        return struct.unpack_from("<I", payload, 6)[0] or None
    if (
        len(payload) >= 71 and payload.startswith(b"\x01\x00\x00\x00")
        and payload[10:14] == bytes(4) and payload[14] in (0, 1)
    ):
        record_id = struct.unpack_from("<I", payload, 39)[0]
        if record_id and all(struct.unpack_from("<I", payload, offset)[0] == record_id for offset in (59, 67)):
            return record_id
    return None


def decode_prefix_one_0190_back_reference(payload: bytes, record_id: int) -> int | None:
    """Read the repeated peer ID from the reciprocal 0x0190 slot layout."""
    offsets = (199, 219, 227, 431, 451, 459)
    if len(payload) < offsets[-1] + 4 or decode_prefix_one_record_id(payload) != record_id:
        return None
    peer_id, = struct.unpack_from("<I", payload, offsets[0])
    if peer_id in (0, record_id):
        return None
    if any(struct.unpack_from("<I", payload, offset)[0] != peer_id for offset in offsets[1:]):
        return None
    return peer_id


def decode_prefix_one_102f0_reference(payload: bytes, record_id: int, account_root_id: int) -> int | None:
    """Read the repeated reference in a 0x102F0 record with a corroborated account root."""
    if len(payload) < 135 or not record_id or not account_root_id or record_id == account_root_id:
        return None
    if decode_prefix_one_record_id(payload) != record_id:
        return None
    if any(struct.unpack_from("<I", payload, offset)[0] != account_root_id for offset in (67, 83, 103, 131)):
        return None
    target, = struct.unpack_from("<I", payload, 55)
    if target in (0, record_id, account_root_id) or struct.unpack_from("<I", payload, 75)[0] != target:
        return None
    return target


def iter_root_scoped_reference_pairs(payload: bytes, account_root_id: int, target_ids: set[int]):
    """Yield offset, target and raw tag for framed pairs with a repeated known root."""
    if not account_root_id or not target_ids:
        return
    root = struct.pack("<I", account_root_id)
    search_offset = 18
    while (root_offset := payload.find(root, search_offset, len(payload) - 16)) >= 0:
        search_offset = root_offset + 1
        offset = root_offset - 12
        if payload[offset - 6:offset] != bytes(6) or payload[offset + 28:offset + 32] != root:
            continue
        target, padding, tag = struct.unpack_from("<III", payload, offset)
        repeated, repeated_padding = struct.unpack_from("<II", payload, offset + 20)
        if (target in target_ids and target not in (0, account_root_id) and target == repeated
                and tag and not padding and not repeated_padding and payload[offset + 16:offset + 20] == bytes(4)):
            yield offset, target, tag


def decode_011a_folder_reference_section(payload: bytes, account_root_id: int) -> tuple[int, int, int] | None:
    """Read the three ordered target IDs in a complete 0x011A/0x00D7 folder section."""
    if len(payload) != 353 or not account_root_id:
        return None
    fields = ((24, 213), (144, 212), (216, 2))
    targets = tuple(struct.unpack_from("<I", payload, offset)[0] for offset, _ in fields)
    if len(set(targets)) != len(fields):
        return None
    frames = set(iter_root_scoped_reference_pairs(payload, account_root_id, set(targets)))
    expected = {(offset, target, tag) for (offset, tag), target in zip(fields, targets)}
    return targets if frames == expected else None


def decode_prefix_six_catalog_id(payload: bytes) -> int | None:
    """Read the repeated self ID in the observed prefix-six catalog layout."""
    if len(payload) < 143 or payload[:4] != b"\x06\0\0\0":
        return None
    record_id, = struct.unpack_from("<I", payload, 39)
    if not record_id:
        return None
    if any(struct.unpack_from("<I", payload, offset)[0] != record_id for offset in (59, 67, 87, 107, 139)):
        return None
    return record_id


def decode_prefix_eight_header_id(payload: bytes) -> int | None:
    """Read a repeated header ID without assuming physical ownership."""
    if (len(payload) < 71 or not payload.startswith(b"\x08\0\0\0")
            or payload[10:14] != bytes(4) or payload[14] not in (0, 1)):
        return None
    candidate, = struct.unpack_from("<I", payload, 39)
    if candidate and all(struct.unpack_from("<I", payload, p)[0] == candidate for p in (59, 67)):
        return candidate
    return None


def iter_prefix_eight_refiner_documents(payload: bytes, root_id: int):
    """Read complete UTF-16LE search-refiner objects from an identified root."""
    if not root_id or decode_prefix_eight_header_id(payload) != root_id:
        return
    for text in extract_utf16le_strings(payload):
        start = text.find("{")
        if start < 0 or len(text) > 16_384:
            continue
        raw = text[start:]
        try:
            document = json.loads(raw)
        except (ValueError, RecursionError):
            continue
        if not isinstance(document, dict) or not {"FolderRefiner", "DateTimeReceivedRefiner"} <= document.keys():
            continue
        if any(
            not key.endswith("Refiner") or not isinstance(value, dict)
            or not isinstance(value.get("Field"), str) or not isinstance(value.get("FieldName"), str)
            for key, value in document.items()
        ):
            continue
        token = raw.encode("utf-16-le") + bytes(2)
        offset = payload.find(token, 71)
        if offset >= 0:
            yield offset, document


def corroborate_prefix_eight_member(payload: bytes, root_id: int, member_id: int) -> int | None:
    """Find the observed repeated 0x01ad fields in a prefix-eight root."""
    if not root_id or member_id in (0, root_id) or decode_prefix_eight_header_id(payload) != root_id:
        return None
    member = struct.pack("<I", member_id)
    start = 71
    while (offset := payload.find(member, start, len(payload) - 403)) >= 0:
        if all(payload[offset + delta:offset + delta + 4] == member for delta in (263, 375, 403)):
            return offset
        start = offset + 1
    return None


def corroborate_811f3_root_blob(slot: bytes, blob: bytes, root_id: int, search_offset: int) -> int | None:
    """Compare prefix-eight physical copies against a verified 0x811f3 slot."""
    if len(slot) != 224_142 or len(blob) != 224_150 or not root_id:
        return None
    if any(decode_prefix_eight_header_id(data) != root_id for data in (slot, blob)):
        return None
    end = search_offset + 63 * 18
    if not 71 <= search_offset < end <= len(slot) or slot[search_offset:end] != blob[search_offset:end]:
        return None
    differences = sum(a != b for a, b in zip(slot, blob))
    return differences if differences <= 128 else None


def corroborate_8008_extended_root(slot: bytes, blob: bytes, root_id: int, member_id: int) -> int | None:
    """Identify the observed extended blob using a full, independently identified slot."""
    if len(slot) != 25_670 or len(blob) != 25_952 or not root_id or member_id in (0, root_id):
        return None
    if not slot.startswith(b"\x01\0\0\0"):
        return None
    root = struct.pack("<I", root_id)
    if any(slot[offset:offset + 4] != root for offset in (39, 67)):
        return None
    # The observed copies differ in two short regions and the appended record.
    if slot[:367] != blob[:367] or slot[369:25_568] != blob[369:25_568]:
        return None
    member = struct.pack("<I", member_id)
    if member in slot:
        return None
    start = 25_664
    if all(blob[start + delta:start + delta + 4] == member for delta in (0, 20, 112, 140, 250, 272)):
        return start
    return None


def iter_prefix_one_member_pairs(payload: bytes, root_id: int, candidate_ids):
    """Find agreeing member ID pairs in an independently identified root."""
    if not root_id or decode_prefix_one_record_id(payload) != root_id:
        return
    for candidate in sorted(set(candidate_ids) - {0, root_id}):
        encoded = struct.pack("<I", candidate)
        start = 71
        while (offset := payload.find(encoded, start, len(payload) - 28)) >= 0:
            if payload[offset + 28:offset + 32] == encoded:
                yield candidate, offset
                break
            start = offset + 1


def iter_prefix_one_016a_references(payload: bytes, root_id: int, candidate_ids):
    """Find framed IDs corroborated by complete top-level 0x016a headers."""
    candidates = set(candidate_ids) - {0, root_id}
    if (not candidates or not root_id or decode_prefix_one_record_id(payload) is None
            or payload[37:43] != struct.pack("<HI", 0x0167, root_id)):
        return
    for candidate in sorted(candidates):
        field = struct.pack("<HII", 0x02F8, candidate, 0)
        offset = payload.find(field, 71)
        if offset >= 71 and payload.find(field, offset + 1) == -1:
            yield candidate, offset + 2


def decode_prefix_two_016a_references(payload: bytes, root_id: int, candidate_ids):
    """Read an adjacent member pair bracketed by the corroborated root ID."""
    candidates = set(candidate_ids) - {0, root_id}
    if not root_id or not payload.startswith(b"\x02\0\0\0") or len(candidates) < 2:
        return ()
    root = struct.pack("<I", root_id)
    groups = []
    for first in sorted(candidates):
        field = struct.pack("<HIIIH", 0x02F8, first, 0, 1, 0x02F8)
        start = 22
        while (at := payload.find(field, start)) >= 0:
            start = at + 1
            second = int.from_bytes(payload[at + 16:at + 20], "little")
            if (second in candidates - {first} and payload[at + 20:at + 24] == bytes(4)
                    and payload[at - 22:at - 18] == root and payload[at + 92:at + 96] == root):
                groups.append(((first, at + 2), (second, at + 16)))
    return groups[0] if len(groups) == 1 else ()


def decode_prefix_one_metadata_ids(payload: bytes) -> tuple[int, int] | None:
    """Return the independently repeated self ID and reference in prefix-one metadata."""
    record_id = decode_prefix_one_record_id(payload)
    if record_id is None:
        return None
    reference = decode_small_metadata_reference(record_id, payload)
    return (record_id, reference) if reference is not None else None


def decode_repeated_blob_record_id(payload: bytes) -> int | None:
    """Verify an embedded ID independently of the blob's object class."""
    if len(payload) < 111 or payload[10:15] != b"\x00\x00\x00\x00\x01":
        return None
    prefix = struct.unpack_from("<I", payload)[0]
    record_id = struct.unpack_from("<I", payload, 39)[0]
    if prefix not in (2, 3, 4, 5) or not record_id:
        return None
    if any(struct.unpack_from("<I", payload, offset)[0] != record_id for offset in (59, 67)):
        return None
    if all(struct.unpack_from("<I", payload, offset)[0] == record_id for offset in (87, 107)):
        return record_id
    if prefix == 2 and len(payload) >= 163 and struct.unpack_from("<I", payload, 159)[0] == record_id:
        return record_id
    return None


def read_indexed_blob_payload(store: HxStoreFile, offset: int, indexed_size: int) -> bytes | None:
    """Read a bounded type-4 candidate at an index entry's exact address and size.

    This is a structural read only. Callers must independently corroborate
    the index identity before accepting payloads that cross page boundaries.
    """
    if offset <= 0 or offset % SLOT_SIZE or not _BLOB_HEADER_SIZE < indexed_size <= DEFAULT_BLOB_LIMIT:
        return None
    if offset + indexed_size > store.file_size:
        return None
    first, start = divmod(offset, PAGE_SIZE)
    last = (offset + indexed_size - 1) // PAGE_SIZE
    header = store.page_data(first)[start:start + _BLOB_HEADER_SIZE]
    flags, compressed_size, declared_size, mode = struct.unpack_from("<4I", header, 16)
    if (
        flags != _BLOB_FLAGS or mode != _LZ4_TYPE or compressed_size + _BLOB_HEADER_SIZE != indexed_size
        or not 0 < declared_size <= DEFAULT_BLOB_LIMIT
    ):
        return None
    raw = b"".join(store.page_data(page) for page in range(first, last + 1))
    try:
        payload = decompress(raw[start + _BLOB_HEADER_SIZE:start + indexed_size], uncompressed_size=declared_size)
    except LZ4BlockError:
        return None
    return payload if len(payload) == declared_size else None


@dataclass(frozen=True, slots=True)
class PrefixOneIndexEntry:
    offset: int
    repeated_record_id: int
    record_id_at_128: int
    value_at_120: int
    value_at_136: int


def iter_prefix_one_index_entries(payload: bytes, index_record_id: int) -> Iterator[PrefixOneIndexEntry]:
    """Read a corroborated fixed-stride region without assigning entry roles."""
    if not payload.startswith(b"\x01\0\0\0") or not 0 < index_record_id <= 0xffffffff:
        return
    needle = struct.pack("<I", index_record_id)
    entries = {}
    offset = payload.find(needle)
    while 0 <= offset <= len(payload) - 193:
        if all(payload[offset + part:offset + part + 4] == needle for part in (16, 36, 64)):
            candidate = struct.unpack_from("<I", payload, offset + 88)[0]
            if candidate and candidate == struct.unpack_from("<I", payload, offset + 108)[0]:
                entries[offset] = PrefixOneIndexEntry(
                    offset, candidate, *(struct.unpack_from("<I", payload, offset + part)[0]
                                         for part in (128, 120, 136)),
                )
        offset = payload.find(needle, offset + 1)
    for offset, entry in entries.items():
        if offset - 193 in entries or offset + 193 in entries:
            yield entry


def find_prefix_one_index_references(
    payload: bytes, target_record_id: int,
) -> Iterator[tuple[int, PrefixOneIndexEntry]]:
    """Find index references to a known ID without assuming the containing ID."""
    if not payload.startswith(b"\x01\0\0\0") or not 0 < target_record_id <= 0xffffffff:
        return
    target = struct.pack("<I", target_record_id)
    containing_ids = set()
    cursor = 88
    while (position := payload.find(target, cursor)) >= 0:
        cursor = position + 1
        start = position - 88
        if all(payload[start + part:start + part + 4] == target for part in (108, 128)):
            word = payload[start:start + 4]
            if any(word) and all(payload[start + part:start + part + 4] == word for part in (16, 36, 64)):
                containing_ids.add(int.from_bytes(word, "little"))

    for containing_id in sorted(containing_ids):
        for entry in iter_prefix_one_index_entries(payload, containing_id):
            if entry.repeated_record_id == entry.record_id_at_128 == target_record_id:
                yield containing_id, entry
