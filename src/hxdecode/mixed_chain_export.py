"""Export reciprocal mixed-record links without assigning object semantics."""

from collections import Counter, defaultdict
import struct

from hxdecode.blob import decode_prefix_six_catalog_id, iter_blob_decodes, iter_root_scoped_reference_pairs
from hxdecode.decompress import decode_store_record
from hxdecode.mixed import (
    decode_0049_alternate_reference, decode_mixed_chain_header, decode_mixed_header,
    iter_mixed_chain_repeated_ids,
)
from hxdecode.omc_categories import (
    decode_hxstore_category_catalog_reference, decode_hxstore_category_pair_mailbox_guid,
    iter_hxstore_category_catalog_entries, iter_omc_category_id_pairs, read_omc_category_catalogs,
)

from hxdecode.sync_folders import sync_mailbox_guid_owners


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


def iter_mixed_chain_member_links(store, *, include_catalogs=False, categories=(), include_category_folders=False):
    """Require a typed child backlink and repeated ID fields in the parent."""
    parents = []
    folder_targets = defaultdict(set)
    pair_payloads = []
    catalog_offsets = defaultdict(set)
    catalog_references = []
    parent_types = set(_PARENT_TYPES.values())
    types_by_id = defaultdict(set)
    member_roots = defaultdict(set)
    for kind, offset, record_id, payload in _physical_payloads(store):
        if categories:
            pairs = list(_category_pairs(kind, offset, payload, categories))
            yield from pairs
            if include_category_folders and any(not pair["in_catalog_entry"] for pair in pairs):
                pair_payloads.append((kind, offset, payload))
        if include_catalogs:
            if (kind == "blob" and (identity := decode_prefix_six_catalog_id(payload))
                    and identity == decode_hxstore_category_catalog_reference(payload)):
                catalog_offsets[identity].add(offset)
            if record_id and (reference := decode_0049_alternate_reference(record_id, payload, source_kind=kind)):
                catalog_references.append((kind, offset, record_id, *reference))
        if not record_id or (header := decode_mixed_header(record_id, payload)) is None:
            continue
        types_by_id[record_id].add(header.object_type)
        if (include_category_folders and header.object_type == 0x004D and header.account_root_id
                and len(payload) == header.declared_size + (8 if kind == "record_slot" else 16)):
            folder_targets[header.account_root_id].add(record_id)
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

    alternate_ids = defaultdict(set)
    for _, _, record_id, account_root, alternate in catalog_references:
        alternate_ids[record_id].add((account_root, alternate))
    for kind, offset, record_id, account_root, alternate in catalog_references:
        offsets = catalog_offsets.get(alternate, ())
        if len(offsets) == 1 and len(alternate_ids[record_id]) == 1 and types_by_id[record_id] == {0x0049}:
            yield {
                "kind": "category_catalog_reference", "source_kind": kind, "source_offset": offset,
                "record_id": record_id, "account_root_id": account_root, "catalog_record_id": alternate,
                "catalog_source_offset": next(iter(offsets)),
            }

    folders = {root: {ident for ident in ids if types_by_id[ident] == {0x004D}}
               for root, ids in folder_targets.items()}
    for kind, offset, payload in pair_payloads:
        for root, ids in folders.items():
            for frame_offset, target, tag in iter_root_scoped_reference_pairs(payload, root, ids):
                yield {
                    "kind": "category_candidate_folder_frame", "source_kind": kind, "source_offset": offset,
                    "frame_offset": frame_offset, "account_root_id": root, "local_folder_id": target, "raw_tag": tag,
                }


def _category_pairs(kind, offset, payload, categories):
    pairs = list(iter_omc_category_id_pairs(payload, categories))
    if not pairs:
        return
    catalog_pairs = {(entry.category_id, entry.entry_offset)
                     for entry in iter_hxstore_category_catalog_entries(payload)}
    for category_id, pair_offset in pairs:
        yield {
            "kind": "category_pair_candidate", "source_kind": kind, "source_offset": offset,
            "category_id": category_id, "pair_offset": pair_offset,
            "in_catalog_entry": (category_id, pair_offset) in catalog_pairs,
            "has_mailbox_guid": decode_hxstore_category_pair_mailbox_guid(payload, pair_offset) is not None,
        }

def audit_category_mailbox_context(store):
    """Count exact framed and literal initialization GUID witnesses separately."""
    profile = store.path.parent
    owners = sync_mailbox_guid_owners(profile)
    categories = tuple(entry for _, entry in read_omc_category_catalogs(profile))
    tokens = {guid: (guid.encode(), guid.encode("utf-16le")) for guid in owners}
    counts = Counter()
    for label, ambiguous in (("unique", False), ("ambiguous", True)):
        counts[f"{label}_initialize_guids"] = sum((len(accounts) > 1) == ambiguous for accounts in owners.values())
        counts[f"{label}_literal_sources"] = 0
        counts[f"{label}_framed_sources"] = 0
    counts["category_pair_sources"] = 0
    if not categories:
        return counts
    for _, _, _, payload in _physical_payloads(store):
        pairs = list(iter_omc_category_id_pairs(payload, categories))
        if not pairs:
            continue
        counts["category_pair_sources"] += 1
        framed = {decode_hxstore_category_pair_mailbox_guid(payload, at) for _, at in pairs}
        for label, ambiguous in (("unique", False), ("ambiguous", True)):
            relevant = [guid for guid, accounts in owners.items() if (len(accounts) > 1) == ambiguous]
            counts[f"{label}_literal_sources"] += any(token in payload for guid in relevant for token in tokens[guid])
            counts[f"{label}_framed_sources"] += any(guid in framed for guid in relevant)
    return counts
