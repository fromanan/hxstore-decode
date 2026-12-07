"""Export decoded inline paths and bounded mail-owner witnesses."""

from collections import defaultdict

from hxdecode.attachment import decode_prefix_one_inline_owner, iter_inline_attachment_references
from hxdecode.blob import decode_prefix_one_record_id, iter_blob_decodes
from hxdecode.decompress import decode_store_record


def iter_inline_witnesses(store, requests):
    candidates = defaultdict(list)
    for request in requests:
        candidates[request["source_offset"]].append(request)
    if not candidates:
        return

    def matches(offset, kind, payload, slot_id=None):
        for request in candidates[offset]:
            if request["source_kind"] not in (kind, "any"):
                continue
            cid = request["content_id"]
            owner_id = request.get("owner_id")
            if owner_id is None:
                paths = {
                    (name, path): True
                    for _, name, path in iter_inline_attachment_references(payload, {cid}, variable_only=True)
                }
                if not request.get("variable_only"):
                    paths.update({
                        (name, path): False
                        for _, name, path in iter_inline_attachment_references(payload, {cid})
                    })
                for (name, path), variable in sorted(paths.items()):
                    yield {"id": request["id"], "filename": name, "relative_path": path[2:], "variable": variable}
                continue
            if slot_id is not None and slot_id != decode_prefix_one_record_id(payload):
                continue
            path = request["relative_path"]
            owner_offset = decode_prefix_one_inline_owner(payload, owner_id, path)
            if owner_offset is not None and (cid, request["filename"], "~/" + path) in set(
                iter_inline_attachment_references(payload, {cid}, variable_only=True)
            ):
                yield {"id": request["id"], "witness_kind": kind, "owner_field_offset": owner_offset}

    for blob in iter_blob_decodes(store):
        if blob.status == "decoded" and blob.offset in candidates:
            yield from matches(blob.offset, "blob", blob.payload)
    for slot in store.iter_data_records():
        offset = slot.slot_header.file_offset
        if offset not in candidates:
            continue
        record_id, payload, status = decode_store_record(store, slot)
        if status in ("declared_length", "recovered_slot_tail"):
            yield from matches(offset, "record_slot", payload, record_id)
