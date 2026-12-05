"""Folder mapping for HxStore email records.

Extracts folder definitions from container records (format 0x0190) and
resolves email-to-folder membership using a 16-byte reference pattern
at a fixed offset in decompressed 0x10013 email records.

Architecture
------------
The Cola engine stores folder hierarchy in large container records
(format 0x0190) that contain paired folder entries in a linked-list
structure.  Each email record (format 0x10013, ObjectType 0xBF)
embeds a folder reference at byte offset 1520 as::

    [uint32 folder_ref] [00 00 00 00] [02 00 00 00] [uint32 account_root_id]

The ``FolderIndex`` class scans both container and email records to
build the complete ref_id -> folder_name mapping.
"""

from __future__ import annotations

import re
import struct
from typing import Iterator

from hxdecode.blob import decode_prefix_one_record_id
from hxdecode.decompress import decode_store_record
from hxdecode.extract import find_rich_time_block
from hxdecode.parser import HxStoreFile
from hxdecode.mixed import decode_mixed_chain_header, decode_mixed_header

# Format type for account container records (hold folder definitions)
_FORMAT_CONTAINER = 0x0190

# Minimum container size to contain a folder name table (bytes)
_MIN_CONTAINER_SIZE = 10_000

# UTF-16LE string pattern (runs of 3+ printable ASCII chars)
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){3,}")

# Max distance (bytes) to search backward from a ref_id entry for a
# folder name string.
_NAME_SEARCH_RANGE = 200

# Offset in decompressed 0x10013 email records where the folder
# reference pattern starts.
_FOLDER_REF_OFFSET = 1520


def extract_folder_ref(decompressed: bytes) -> int | None:
    """Extract the folder reference ID from a decompressed email record.

    Looks for the 16-byte pattern at offset 1520::

        [uint32 folder_ref] [uint32 0] [uint32 2] [uint32 root_id]

    Args:
        decompressed: Decompressed payload of a 0x10013 email record.

    Returns:
        The folder reference ID, or None if the pattern is not found.
    """
    if len(decompressed) < _FOLDER_REF_OFFSET + 16:
        return None

    ref, zero, two = struct.unpack_from("<III", decompressed, _FOLDER_REF_OFFSET)
    if zero == 0 and two == 2 and ref > 0:
        return ref

    return None


def decode_message_folder_reference(record_id, data):
    """Return (account root, folder ID, offset) for a validated mail header.

    The original layout places the reference at 1520. Another observed
    layout uses 1182. Confirm the account root and refuse conflicting fields.
    The caller must resolve the result against a typed folder object.
    """
    header = decode_mixed_header(record_id, data)
    if not header or header.object_name != "message_header" or not header.account_root_id:
        return None
    references = {}
    for offset in (1182, _FOLDER_REF_OFFSET):
        if len(data) < offset + 16:
            continue
        ref, zero, marker, root = struct.unpack_from("<IIII", data, offset)
        if ref and ref != root and zero == 0 and marker == 2 and root == header.account_root_id:
            references.setdefault(ref, offset)
    if len(references) != 1:
        return None
    ref, offset = next(iter(references.items()))
    return header.account_root_id, ref, offset


def decode_folder_record_id_field(record_id, data):
    """Return the root and byte-36 ID of a typed folder without assigning semantics."""
    header = decode_mixed_header(record_id, data)
    if header is None or header.object_name != "folder" or not header.account_root_id:
        return None
    field, = struct.unpack_from("<I", data, 36)
    return (header.account_root_id, field) if field else None


def iter_listed_folder_identities(record_id, data, remote_ids):
    """Yield typed local pointers paired with exact immutable IDs in folder listings."""
    header = decode_mixed_header(record_id, data)
    if not header or header.object_name != "folder" or not header.account_root_id:
        return
    marker = struct.pack("<III", 0, 2, header.account_root_id)
    for match in re.finditer(re.escape(marker), data):
        pointer = match.start() - 4
        if pointer < 64:
            continue
        local_id, = struct.unpack_from("<I", data, pointer)
        if not local_id or local_id == record_id:
            continue
        for delta in (1220, 1221):
            identity = bytes(data[pointer + delta:pointer + delta + 89])
            if len(identity) == 89 and identity in remote_ids:
                yield header.account_root_id, local_id, identity, pointer, pointer + delta


def iter_01ae_folder_references(record_id: int, data: bytes, remote_ids, *, source_kind: str):
    """Read length-framed immutable folder IDs from validated 0x01ae records."""
    header = decode_mixed_chain_header(record_id, data, source_kind=source_kind)
    if header is None or header.object_type != 0x01AE:
        return
    for identity in remote_ids:
        if len(identity) != 89:
            continue
        for match in re.finditer(re.escape(identity), data):
            offset = match.start()
            if offset >= 68 and data[offset - 4:offset] == b"Y\0\0\0":
                yield identity, offset


def iter_prefix_one_folder_identities(root_id: int, data: bytes, remote_ids):
    """Match exact immutable folder IDs in the prefix-one rooted listing."""
    if not root_id or decode_prefix_one_record_id(data) != root_id:
        return
    for identity in remote_ids:
        if len(identity) != 89:
            continue
        for match in re.finditer(re.escape(identity), data):
            offset = match.start()
            pointer = offset - 12
            if pointer < 71 or data[offset - 8:offset] != b"\0\0\0\0Y\0\0\0":
                continue
            local_id, = struct.unpack_from("<I", data, pointer)
            if local_id not in (0, root_id):
                yield local_id, identity, pointer


def iter_811f3_folder_identities(record_format: int, data: bytes, remote_ids):
    """Find exact known immutable folder IDs with the container's local pointer."""
    if record_format != 0x811F3 or len(data) != 224_142:
        return
    for identity in remote_ids:
        if len(identity) != 89:
            continue
        for match in re.finditer(re.escape(identity), data):
            offset = match.start()
            if offset < 102:
                continue
            pointer = offset - 102
            local_id, zero, marker, root = struct.unpack_from("<IIII", data, pointer)
            if local_id and root and local_id != root and zero == 0 and marker == 2:
                yield root, local_id, identity, pointer, offset


def iter_folder_root_member_ids(record_format: int | None, payload: bytes, candidate_ids, *, source_kind="record_slot"):
    """Find complete repeated local folder IDs in the observed root-record layouts."""
    distances = (20, 256, 284, 312, 340, 696, 724, 744, 772)
    if len(payload) < 64 + distances[-1] + 4:
        return
    slot = source_kind == "record_slot" and record_format in (0x0190, 0x06B0, 0x607F1)
    blob = source_kind == "blob" and record_format is None and payload[:4] in (bytes(4), b"\x01\0\0\0")
    if not (slot or blob):
        return
    for candidate in sorted(set(candidate_ids) - {0}):
        encoded = struct.pack("<I", candidate)
        start = 64
        while (offset := payload.find(encoded, start, len(payload) - distances[-1])) >= 0:
            if all(payload[offset + distance:offset + distance + 4] == encoded for distance in distances):
                yield candidate, offset
                break
            start = offset + 1


def decode_rich_message_folder_reference(
    data: bytes, record_format: int | None = None,
) -> tuple[int, int, int] | None:
    """Read the alternate slot pointer after its corroborating timestamp fields."""
    block = find_rich_time_block(record_format, data)
    if block is None:
        return None
    anchor, received = block
    short_layout = record_format in (0x108F1, 0x104F5, 0x104FD) and anchor == 311 and data[:4] == b"\x01\0\0\0"
    pointer_delta, receive_delta = (316, 456) if short_layout else (628, 552)
    offset = anchor + pointer_delta
    end = anchor + max(pointer_delta + 16, receive_delta + 8)
    if len(data) < end or struct.unpack_from("<Q", data, anchor + receive_delta)[0] != received:
        return None
    ref, zero, marker, root = struct.unpack_from("<IIII", data, offset)
    if not ref or not root or ref == root or zero != 0 or marker != 2:
        return None
    if short_layout:
        first = struct.unpack_from("<I", data, anchor - 24)[0]
        second = struct.unpack_from("<I", data, anchor - 8)[0]
        if first != root or second != root:
            return None
    return root, ref, offset


class FolderIndex:
    """Maps email records to their containing folders.

    Usage::

        store = HxStoreFile(path)
        folders = FolderIndex(store)
        for rec in store.iter_data_records():
            ...
            name = folders.get_folder(decompressed)
    """

    def __init__(self, store: HxStoreFile) -> None:
        self._ref_to_name: dict[int, str] = {}
        self._build(store)

    @property
    def folders(self) -> dict[int, str]:
        """Return the complete ref_id -> folder_name mapping."""
        return dict(self._ref_to_name)

    def get_folder(self, decompressed: bytes) -> str | None:
        """Return the folder name for a decompressed email record.

        Args:
            decompressed: Decompressed payload bytes.

        Returns:
            Folder name string, or None if folder cannot be resolved.
        """
        ref = extract_folder_ref(decompressed)
        if ref is None:
            return None
        return self._ref_to_name.get(ref)

    def _build(self, store: HxStoreFile) -> None:
        """Scan container records to build the folder name table."""
        for rec in store.iter_data_records():
            if len(rec.raw_data) < 12:
                continue
            raw_fmt = struct.unpack_from("<I", rec.raw_data, 8)[0]
            if raw_fmt != _FORMAT_CONTAINER:
                continue

            rec_id, decompressed, _ = decode_store_record(store, rec)
            if len(decompressed) < _MIN_CONTAINER_SIZE:
                continue

            # The container's own record ID is the account root ID
            self._extract_folder_names(decompressed, rec_id)

    def _extract_folder_names(self, data: bytes, root_id: int) -> None:
        """Extract folder names from a container record.

        Container records store folder entries in a linked-list structure
        where each folder has a paired entry.  The first entry of each
        pair contains the folder's own ref_id, and the second contains
        the next folder's ref_id.  By processing entries sequentially
        and allowing overwrites, the last mapping per ref_id gives the
        correct folder name.

        Args:
            data: Decompressed container record payload.
            root_id: The account root record ID.
        """
        # Find all [ref, 0, 2, root_id] patterns
        root_pattern = struct.pack("<III", 0, 2, root_id)
        entries: list[tuple[int, int]] = []  # (offset, ref_id)
        pos = 4
        while pos < len(data):
            idx = data.find(root_pattern, pos)
            if idx == -1 or idx < 4:
                break
            ref_id = struct.unpack_from("<I", data, idx - 4)[0]
            if ref_id > 0:
                entries.append((idx - 4, ref_id))
            pos = idx + 1

        # Find all UTF-16LE strings with byte positions
        strings: list[tuple[int, int, str]] = []  # (start, end, text)
        for m in _UTF16_RE.finditer(data):
            try:
                text = m.group().decode("utf-16-le").strip()
            except UnicodeDecodeError:
                continue
            if len(text) >= 2:
                strings.append((m.start(), m.end(), text))

        # For each ref_id entry, find the first UTF-16LE string (by
        # offset) that ends within _NAME_SEARCH_RANGE bytes before it.
        # Allow overwrites so that linked-list second entries get
        # corrected by the next folder's first entry.
        for entry_off, ref_id in entries:
            candidates: list[tuple[int, str]] = []
            for s_start, s_end, text in strings:
                if s_end <= entry_off and entry_off - s_start < _NAME_SEARCH_RANGE:
                    candidates.append((s_start, text))

            if candidates:
                candidates.sort()
                self._ref_to_name[ref_id] = candidates[0][1]
