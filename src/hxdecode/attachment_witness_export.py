"""Read physical attachment witnesses requested by an archive consumer."""

from collections import defaultdict

from hxdecode.attachment import (
    corroborate_rich_body_attachment_id, corroborate_rich_slot_attachment_descriptor, corroborate_short_attachment_id,
    decode_adjacent_attachment_filename,
)
from hxdecode.blob import iter_blob_decodes
from hxdecode.blob_body import message_id_candidates
from hxdecode.extract import extract_utf16le_strings
from hxdecode.decompress import decode_store_record


def iter_attachment_witnesses(store, requests):
    candidates = defaultdict(list)
    header_candidates = defaultdict(list)
    report_ambiguity = set()
    for request in requests:
        identifier = bytes.fromhex(request["attachment_id"])
        if len(identifier) != 72:
            raise ValueError("Expected a 72-byte attachment identifier.")
        if request.get("header_only"):
            header_candidates[request["message_id"]].append((request, identifier))
            if request.get("report_ambiguity"):
                report_ambiguity.add(request["id"])
        else:
            candidates[request["source_offset"]].append((request, identifier))
    if not candidates and not header_candidates:
        return

    reported = set()

    def matches(offset, payload, *, is_blob):
        for request, identifier in candidates[offset]:
            request_id = request["id"]
            if request_id in reported:
                continue
            path = request["relative_path"]
            if request.get("rich_body"):
                if is_blob:
                    layout = corroborate_rich_body_attachment_id(payload, path, identifier)
                    if not layout and corroborate_short_attachment_id(payload, path, identifier):
                        layout = "short_descriptor"
                    if layout:
                        reported.add(request_id)
                        yield {"id": request_id, "layout": layout}
                continue
            descriptor = corroborate_rich_slot_attachment_descriptor(payload, path, identifier, request["download_size"])
            if descriptor or corroborate_short_attachment_id(payload, path, identifier):
                media_type, filename = descriptor or (None, None)
                reported.add(request_id)
                yield {"id": request_id, "media_type": media_type, "filename": filename}

    header_matches = defaultdict(list)
    for blob in iter_blob_decodes(store):
        if blob.status != "decoded":
            continue
        if blob.offset in candidates:
            yield from matches(blob.offset, blob.payload, is_blob=True)
        if header_candidates:
            message_ids = message_id_candidates(extract_utf16le_strings(blob.payload))
            for message_id in message_ids:
                for request, identifier in header_candidates.get(message_id, ()):
                    if identifier not in blob.payload:
                        continue
                    layout = corroborate_rich_body_attachment_id(blob.payload, request["relative_path"], identifier)
                    if layout is not None:
                        filename = (decode_adjacent_attachment_filename(blob.payload, request["relative_path"])
                                    if request.get("include_filename") else None)
                        header_matches[request["id"]].append((blob.offset, layout, filename))
    for request_id, witnesses in header_matches.items():
        if len(witnesses) == 1:
            offset, layout, filename = witnesses[0]
            witness = {"id": request_id, "source_offset": offset, "layout": layout}
            if filename is not None:
                witness["filename"] = filename
            yield witness
        elif request_id in report_ambiguity:
            yield {"id": request_id, "layout": "ambiguous"}
    for slot in store.iter_data_records():
        offset = slot.slot_header.file_offset
        if offset not in candidates:
            continue
        _, payload, status = decode_store_record(store, slot)
        if status in ("declared_length", "recovered_slot_tail"):
            yield from matches(offset, payload, is_blob=False)
