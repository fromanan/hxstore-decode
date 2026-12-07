"""Decode the independent header and body witnesses of compact message entries."""

from collections import defaultdict

from hxdecode.blob import (
    decode_prefix_one_record_id, decode_repeated_blob_record_id, iter_blob_decodes, read_indexed_blob_payload,
)
from hxdecode.blob_body import decode_blob_body_reference, decode_local_mail_message_id, decode_rich_blob_record_id
from hxdecode.blob_mail import decode_blob_header
from hxdecode.body import extract_unique_closed_html
from hxdecode.constants import PAGE_SIZE, SLOT_SIZE
from hxdecode.decompress import decode_store_record
from hxdecode.extract import extract_dotnet_timestamp, extract_utf16le_strings
from hxdecode.folder import decode_message_folder_reference
from hxdecode.mixed import decode_mixed_header, decode_mixed_message_times


def iter_compact_copy_evidence(store, entries, slot_targets):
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
        if evidence := _decode_compact_copy(store, entry, slots, blobs):
            yield evidence


def _decode_compact_copy(store, entry, slots, blobs):
    header_id, body_id = entry["header_record_ref"], entry["body_record_ref"]
    if not header_id or not body_id or slots[body_id] or len(blobs[body_id]) != 1:
        return None
    body_offset, compressed = next(iter(blobs[body_id]))
    if not slots[header_id] and len(blobs[header_id]) == 1:
        header_kind = "blob"
        header_offset, compressed_header = next(iter(blobs[header_id]))
        header = read_indexed_blob_payload(store, header_offset, compressed_header + 40)
    elif not blobs[header_id] and len(slots[header_id]) == 1:
        header_kind = "record_slot"
        header_offset = next(iter(slots[header_id]))
        page, within = divmod(header_offset, PAGE_SIZE)
        slot = store.read_record(page, within // SLOT_SIZE)
        if slot is None:
            return None
        ident, header, status = decode_store_record(store, slot)
        if ident != header_id or status not in ("declared_length", "recovered_slot_tail"):
            return None
    else:
        return None
    envelope = decode_mixed_header(header_id, header) if header else None
    if not envelope or envelope.object_name != "message_header" or header_offset == body_offset:
        return None
    body = read_indexed_blob_payload(store, body_offset, compressed + 40)
    if not body or decode_repeated_blob_record_id(body) != body_id or decode_blob_body_reference(header_id, header) != body_id:
        return None
    folder = decode_message_folder_reference(header_id, header)
    times = decode_mixed_message_times(header_id, header)
    if (not folder or folder[:2] != (entry["account_root_id"], entry["local_folder_id"])
            or not times or not times.sent_at or not times.received_at):
        return None
    clock, body_clock = extract_dotnet_timestamp(header), extract_dotnet_timestamp(body)
    if not clock or clock != body_clock or clock.isoformat() != entry["timestamp_utc"]:
        return None
    primary = decode_local_mail_message_id(extract_utf16le_strings(header), allow_adjacent_pair=True)
    if not primary or primary != decode_local_mail_message_id(extract_utf16le_strings(body), allow_adjacent_pair=True):
        return None
    html = extract_unique_closed_html(body)
    if not html:
        return None
    return {
        "kind": "compact_message_copy", "source_offset": entry["source_offset"], "entry_offset": entry["entry_offset"],
        "header_source_kind": header_kind, "header_offset": header_offset, "body_offset": body_offset,
        "sent_at": times.sent_at.isoformat(), "received_at": times.received_at.isoformat(),
        "primary_message_id": primary, "formatted_html": html,
    }
