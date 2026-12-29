"""Export reciprocal mixed-record links without assigning object semantics."""

from collections import defaultdict
import struct

from hxdecode.blob import iter_blob_decodes
from hxdecode.decompress import decode_store_record
from hxdecode.mixed import decode_mixed_chain_header, decode_mixed_header, iter_mixed_chain_repeated_ids


_PARENT_TYPES = {0x02BD: 0x02A5, 0x0288: 0x02A5, 0x02A9: 0x02A8}


def _physical_payloads(store):
    for record in store.iter_data_records():
        record_id, payload, status = decode_store_record(store, record)
        if status in ("declared_length", "recovered_slot_tail"):
            yield "record_slot", record.slot_header.file_offset, record_id, payload
    for blob in iter_blob_decodes(store):
        if blob.status == "decoded" and blob.payload and len(blob.payload) >= 64:
            record_id = struct.unpack_from("<I", blob.payload, 20)[0]
            yield "blob", blob.offset, record_id, blob.payload


def iter_mixed_chain_member_links(store):
    """Require a typed child backlink and repeated ID fields in the parent."""
    parents = []
    parent_types = set(_PARENT_TYPES.values())
    types_by_id = defaultdict(set)
    member_roots = defaultdict(set)
    for kind, offset, record_id, payload in _physical_payloads(store):
        if not record_id or (header := decode_mixed_header(record_id, payload)) is None:
            continue
        types_by_id[record_id].add(header.object_type)
        if header.object_type not in parent_types and header.object_type not in _PARENT_TYPES:
            continue
        if decode_mixed_chain_header(record_id, payload, source_kind=kind) is None:
            continue
        if header.object_type in parent_types:
            parents.append((kind, offset, record_id, header.object_type, payload))
        elif header.account_root_id and header.account_root_id != record_id:
            member_roots[record_id].add((header.object_type, header.account_root_id))

    children = defaultdict(set)
    for member, roots in member_roots.items():
        if len(roots) == 1:
            object_type, parent = next(iter(roots))
            if types_by_id[member] == {object_type} and types_by_id[parent] == {_PARENT_TYPES[object_type]}:
                children[parent, object_type].add(member)

    for kind, offset, parent_id, parent_type, payload in parents:
        for child_type, required_parent in _PARENT_TYPES.items():
            if parent_type != required_parent:
                continue
            for child, at in iter_mixed_chain_repeated_ids(
                parent_id, payload, children.get((parent_id, child_type), ()), source_kind=kind,
                target_object_type=0x0288 if child_type == 0x0288 else None,
            ):
                yield {
                    "source_kind": kind, "source_offset": offset, "parent_id": parent_id,
                    "child_id": child, "child_object_type": child_type, "first_field_offset": at,
                }
