"""Decode the independent header and body witnesses of compact message entries."""

from collections import defaultdict
from datetime import datetime

from hxdecode.blob import (
    BlobDecode, decode_prefix_one_record_id, decode_repeated_blob_record_id, iter_blob_decodes, read_indexed_blob_payload,
)
from hxdecode.blob_body import (
    decode_blob_body_reference, decode_local_mail_message_id, decode_repeated_body_reference, decode_rich_blob_record_id,
)
from hxdecode.blob_mail import decode_blob_header
from hxdecode.body import extract_unique_closed_html, message_id_candidates
from hxdecode.cola_index import iter_index_nodes
from hxdecode.constants import PAGE_SIZE, SLOT_SIZE
from hxdecode.decompress import decode_store_record, slot_decode_failure
from hxdecode.extract import extract_dotnet_timestamp, extract_utf16le_strings
from hxdecode.folder import decode_message_folder_reference
from hxdecode.index_links import IndexTarget, iter_verified_index_links
from hxdecode.mixed import decode_mixed_header, decode_mixed_message_times


def iter_compact_copy_evidence(store, entries, slot_targets, *, include_member_bodies=False, sync_headers=()):
    relevant = {ref for entry in entries for ref in (entry["header_record_ref"], entry["body_record_ref"]) if ref}
    if not relevant:
        return
    slots = defaultdict(set)
    candidates = []
    for target in slot_targets:
        if target.record_id in relevant:
            slots[target.record_id].add(target.file_offset)
            candidates.append(target)

    blobs = defaultdict(set)
    for blob in iter_blob_decodes(store):
        if blob.status != "decoded" or blob.payload is None:
            continue
        decoded = decode_blob_header(blob)
        ident = (decoded[0] if decoded else decode_rich_blob_record_id(blob)
                 or decode_prefix_one_record_id(blob.payload) or decode_repeated_blob_record_id(blob.payload))
        if ident in relevant:
            blobs[ident].add((blob.offset, blob.compressed_size))
    sync_identities = {
        (row.metadata.internet_message_id, row.display_time)
        for row in sync_headers if row.metadata.internet_message_id and row.display_time
    }
    indexed_targets = frozenset()
    if include_member_bodies and sync_identities:
        mixed_ids = slots.keys() & blobs.keys()
        targets = [target for target in candidates if target.record_id in mixed_ids]
        targets.extend(IndexTarget(offset, "blob", size, ident)
                       for ident in sorted(mixed_ids) for offset, size in sorted(blobs[ident]))
        if targets:
            indexed_targets = frozenset(
                (link.target.record_id, link.target.kind, link.target.file_offset)
                for link in iter_verified_index_links(iter_index_nodes(store), targets)
                if link.verification == "address_size_and_record_id"
            )
    for entry in entries:
        yield from _decode_compact_copy(store, entry, slots, blobs, include_member_bodies, sync_identities, indexed_targets)


def _read_complete_copies(store, identity, slots, blobs):
    for offset, compressed in sorted(blobs[identity]):
        payload = read_indexed_blob_payload(store, offset, compressed + 40)
        if payload:
            yield "blob", offset, payload

    for offset in sorted(slots[identity]):
        page, within = divmod(offset, PAGE_SIZE)
        slot = store.read_record(page, within // SLOT_SIZE)
        if slot is None:
            continue
        ident, payload, status = decode_store_record(store, slot)
        if ident == identity and status in ("declared_length", "recovered_slot_tail"):
            yield "record_slot", offset, payload


def _read_unique_copy(store, identity, slots, blobs):
    if len(slots[identity]) + len(blobs[identity]) != 1:
        return None
    return next(_read_complete_copies(store, identity, slots, blobs), None)


def _read_bounded_body_slot(store, identity, slots, blobs):
    if len(slots[identity]) != 1 or blobs[identity]:
        return None
    offset = next(iter(slots[identity]))
    page, within = divmod(offset, PAGE_SIZE)
    slot = store.read_record(page, within // SLOT_SIZE)
    if slot is None or int.from_bytes(slot.raw_data[8:12], "little") != 0x02B0:
        return None
    ident, payload, status = decode_store_record(store, slot)
    if (ident == identity and status == "length_mismatch"
            and slot.slot_header.size_b - 8 - len(payload) == 17
            and slot_decode_failure(slot) == ("truncated_offset", 1)):
        return "record_slot", offset, payload
    return None


def _read_indexed_body_over_bad_slot(store, identity, slots, blobs, indexed_targets):
    if len(slots[identity]) != 1 or len(blobs[identity]) != 1:
        return None
    blob_offset, compressed = next(iter(blobs[identity]))
    slot_offset = next(iter(slots[identity]))
    if ((identity, "blob", blob_offset) not in indexed_targets
            or (identity, "record_slot", slot_offset) in indexed_targets):
        return None
    page, within = divmod(slot_offset, PAGE_SIZE)
    slot = store.read_record(page, within // SLOT_SIZE)
    if slot is None:
        return None
    ident, partial, status = decode_store_record(store, slot)
    if ident != identity or status != "length_mismatch" or slot_decode_failure(slot)[0] != "bad_offset":
        return None
    payload = read_indexed_blob_payload(store, blob_offset, compressed + 40)
    if not payload:
        return None
    partial_id = decode_local_mail_message_id(extract_utf16le_strings(partial), allow_adjacent_pair=True)
    if partial_id and partial_id != decode_local_mail_message_id(
        extract_utf16le_strings(payload), allow_adjacent_pair=True,
    ):
        return None
    partial_html = extract_unique_closed_html(partial)
    if partial_html and partial_html != extract_unique_closed_html(payload):
        return None
    return "blob", blob_offset, payload


def _decode_compact_copy(store, entry, slots, blobs, include_member_bodies,
                         sync_identities=frozenset(), indexed_targets=frozenset()):
    header_id, body_id = entry["header_record_ref"], entry["body_record_ref"]
    if not header_id or not body_id or header_id == body_id:
        return
    if not include_member_bodies and (slots[body_id] or len(blobs[body_id]) != 1):
        return

    header_copy = _read_unique_copy(store, header_id, slots, blobs)
    body_copy = _read_unique_copy(store, body_id, slots, blobs)
    if header_copy is not None and body_copy is not None:
        yield from _decode_compact_pair(entry, header_copy, body_copy, include_member_bodies, sync_identities,
                                        unique_physical_pair=True)
        return
    if not include_member_bodies:
        return

    if header_copy is not None and body_copy is None:
        bounded_body = _read_bounded_body_slot(store, body_id, slots, blobs)
        if bounded_body is not None:
            yield from _decode_compact_pair(entry, header_copy, bounded_body, True, sync_identities,
                                            unique_physical_pair=True, bounded_body_slot=True)
            return

        indexed_body = _read_indexed_body_over_bad_slot(store, body_id, slots, blobs, indexed_targets)
        if indexed_body is not None:
            yield from _decode_compact_pair(entry, header_copy, indexed_body, True, sync_identities,
                                            unique_physical_pair=True, indexed_body_blob=True)
            return

    headers = list(_read_complete_copies(store, header_id, slots, blobs))
    bodies = list(_read_complete_copies(store, body_id, slots, blobs))
    if (len(headers) != len(slots[header_id]) + len(blobs[header_id])
            or len(bodies) != len(slots[body_id]) + len(blobs[body_id])):
        return
    verified = {}
    for header in headers:
        for body in bodies:
            for witness in _decode_compact_pair(entry, header, body, True, sync_identities):
                if witness["kind"] == "compact_member_body":
                    key = (witness["primary_message_id"], witness["formatted_html"])
                    if key not in verified or witness["identity_evidence"] == "physical_primary":
                        verified[key] = witness
                    if len(verified) > 1:
                        return
    yield from verified.values()


def _decode_compact_pair(entry, header_copy, body_copy, include_member_bodies, sync_identities,
                         *, unique_physical_pair=False, bounded_body_slot=False, indexed_body_blob=False):
    header_id, body_id = entry["header_record_ref"], entry["body_record_ref"]
    header_kind, header_offset, header = header_copy
    body_kind, body_offset, body = body_copy
    envelope = decode_mixed_header(header_id, header)
    if not envelope or envelope.object_name != "message_header" or header_offset == body_offset:
        return
    primary_ref = decode_blob_body_reference(header_id, header) == body_id
    repeated_ref = include_member_bodies and decode_repeated_body_reference(header_id, header) == body_id
    if body_kind == "blob" and decode_repeated_blob_record_id(body) != body_id:
        # Rich mail blobs have a separate repeated-ID layout.
        if not repeated_ref or decode_rich_blob_record_id(
            BlobDecode(body_offset, 0, len(body), "decoded", body)
        ) != body_id:
            return
        primary_ref = False
    if not primary_ref and not repeated_ref:
        return
    clock = extract_dotnet_timestamp(header)
    body_clock = extract_dotnet_timestamp(body)
    matching_clocks = clock and clock == body_clock and clock.isoformat() == entry["timestamp_utc"]
    if (bounded_body_slot or indexed_body_blob) and not matching_clocks:
        return
    needs_sync_identity = bounded_body_slot or indexed_body_blob or not matching_clocks
    if needs_sync_identity and not (repeated_ref and unique_physical_pair):
        return
    header_strings, body_strings = extract_utf16le_strings(header), extract_utf16le_strings(body)
    primary = decode_local_mail_message_id(header_strings, allow_adjacent_pair=True)
    body_primary = decode_local_mail_message_id(body_strings, allow_adjacent_pair=True)
    identity_evidence = "physical_primary"
    if needs_sync_identity:
        if not primary or primary != body_primary:
            return
        expected_clock = datetime.fromisoformat(entry["timestamp_utc"])
        shared_ids = message_id_candidates(header_strings) & message_id_candidates(body_strings)
        if {candidate for candidate in shared_ids if (candidate, expected_clock) in sync_identities} != {primary}:
            return
        if bounded_body_slot:
            identity_evidence = "bounded_slot_sync_display"
        elif indexed_body_blob:
            identity_evidence = "indexed_blob_sync_display"
        else:
            identity_evidence = "physical_id_sync_display"
    elif not primary and not body_primary and repeated_ref:
        shared_ids = message_id_candidates(header_strings) & message_id_candidates(body_strings)
        matches = {candidate for candidate in shared_ids if (candidate, clock) in sync_identities}
        if len(matches) == 1:
            primary = body_primary = next(iter(matches))
            identity_evidence = "shared_id_sync_display"
    if not primary or primary != body_primary:
        return
    html = extract_unique_closed_html(body)
    if not html:
        return

    evidence = {
        "source_offset": entry["source_offset"], "entry_offset": entry["entry_offset"],
        "header_source_kind": header_kind, "header_offset": header_offset, "body_offset": body_offset,
        "primary_message_id": primary, "formatted_html": html,
    }
    if repeated_ref:
        yield {"kind": "compact_member_body", **evidence, "body_source_kind": body_kind,
               "identity_evidence": identity_evidence}
    if not primary_ref or body_kind != "blob" or identity_evidence != "physical_primary":
        return
    folder = decode_message_folder_reference(header_id, header)
    times = decode_mixed_message_times(header_id, header)
    if (folder and folder[:2] == (entry["account_root_id"], entry["local_folder_id"])
            and times and times.sent_at and times.received_at):
        yield {
            "kind": "compact_message_copy", **evidence,
            "sent_at": times.sent_at.isoformat(), "received_at": times.received_at.isoformat(),
        }
