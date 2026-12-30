"""Decode the independent header and body witnesses of compact message entries."""

from collections import defaultdict

from hxdecode.blob import (
    BlobDecode, decode_prefix_one_record_id, decode_repeated_blob_record_id, iter_blob_decodes, read_indexed_blob_payload,
)
from hxdecode.blob_body import (
    decode_blob_body_reference, decode_local_mail_message_id, decode_repeated_body_reference, decode_rich_blob_record_id,
)
from hxdecode.blob_mail import decode_blob_header
from hxdecode.body import extract_unique_closed_html
from hxdecode.constants import PAGE_SIZE, SLOT_SIZE
from hxdecode.decompress import decode_store_record
from hxdecode.extract import extract_dotnet_timestamp, extract_utf16le_strings
from hxdecode.folder import decode_message_folder_reference
from hxdecode.mixed import decode_mixed_header, decode_mixed_message_times


def iter_compact_copy_evidence(store, entries, slot_targets, *, include_member_bodies=False):
    relevant = {ref for entry in entries for ref in (entry["header_record_ref"], entry["body_record_ref"]) if ref}
    if not relevant:
        return
    slots = defaultdict(set)
    for target in slot_targets:
        if target.record_id in relevant:
            slots[target.record_id].add(target.file_offset)

    blobs = defaultdict(set)
    for blob in iter_blob_decodes(store):
        if blob.status != "decoded" or blob.payload is None:
            continue
        decoded = decode_blob_header(blob)
        ident = (decoded[0] if decoded else decode_rich_blob_record_id(blob)
                 or decode_prefix_one_record_id(blob.payload) or decode_repeated_blob_record_id(blob.payload))
        if ident in relevant:
            blobs[ident].add((blob.offset, blob.compressed_size))
    for entry in entries:
        yield from _decode_compact_copy(store, entry, slots, blobs, include_member_bodies)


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


def _decode_compact_copy(store, entry, slots, blobs, include_member_bodies):
    header_id, body_id = entry["header_record_ref"], entry["body_record_ref"]
    if not header_id or not body_id or header_id == body_id:
        return
    if not include_member_bodies and (slots[body_id] or len(blobs[body_id]) != 1):
        return

    header_copy = _read_unique_copy(store, header_id, slots, blobs)
    body_copy = _read_unique_copy(store, body_id, slots, blobs)
    if header_copy is not None and body_copy is not None:
        yield from _decode_compact_pair(entry, header_copy, body_copy, include_member_bodies)
        return
    if not include_member_bodies:
        return

    headers = list(_read_complete_copies(store, header_id, slots, blobs))
    bodies = list(_read_complete_copies(store, body_id, slots, blobs))
    if (len(headers) != len(slots[header_id]) + len(blobs[header_id])
            or len(bodies) != len(slots[body_id]) + len(blobs[body_id])):
        return
    verified = {}
    for header in headers:
        for body in bodies:
            for witness in _decode_compact_pair(entry, header, body, include_member_bodies=True):
                if witness["kind"] == "compact_member_body":
                    key = (witness["primary_message_id"], witness["formatted_html"])
                    verified.setdefault(key, witness)
                    if len(verified) > 1:
                        return
    yield from verified.values()


def _decode_compact_pair(entry, header_copy, body_copy, include_member_bodies):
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
    if not clock or clock != extract_dotnet_timestamp(body) or clock.isoformat() != entry["timestamp_utc"]:
        return
    primary = decode_local_mail_message_id(extract_utf16le_strings(header), allow_adjacent_pair=True)
    if not primary or primary != decode_local_mail_message_id(extract_utf16le_strings(body), allow_adjacent_pair=True):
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
        yield {"kind": "compact_member_body", **evidence, "body_source_kind": body_kind}
    if not primary_ref or body_kind != "blob":
        return
    folder = decode_message_folder_reference(header_id, header)
    times = decode_mixed_message_times(header_id, header)
    if (folder and folder[:2] == (entry["account_root_id"], entry["local_folder_id"])
            and times and times.sent_at and times.received_at):
        yield {
            "kind": "compact_message_copy", **evidence,
            "sent_at": times.sent_at.isoformat(), "received_at": times.received_at.isoformat(),
        }
