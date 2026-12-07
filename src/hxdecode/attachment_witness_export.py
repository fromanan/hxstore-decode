"""Read physical attachment witnesses requested by an archive consumer."""

from collections import defaultdict

from hxdecode.attachment import (
    corroborate_rich_body_attachment_id, corroborate_rich_slot_attachment_descriptor, corroborate_short_attachment_id,
)
from hxdecode.blob import iter_blob_decodes
from hxdecode.decompress import decode_store_record


def iter_attachment_witnesses(store, requests):
    candidates = defaultdict(list)
    for request in requests:
        identifier = bytes.fromhex(request["attachment_id"])
        if len(identifier) != 72:
            raise ValueError("Expected a 72-byte attachment identifier.")
        candidates[request["source_offset"]].append((request, identifier))
    if not candidates:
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

    for blob in iter_blob_decodes(store):
        if blob.status == "decoded" and blob.offset in candidates:
            yield from matches(blob.offset, blob.payload, is_blob=True)
    for slot in store.iter_data_records():
        offset = slot.slot_header.file_offset
        if offset not in candidates:
            continue
        _, payload, status = decode_store_record(store, slot)
        if status in ("declared_length", "recovered_slot_tail"):
            yield from matches(offset, payload, is_blob=False)
