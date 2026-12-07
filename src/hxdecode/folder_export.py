"""Export decoded local Outlook folder identities and message pointers."""

import struct

from hxdecode.blob import iter_blob_decodes
from hxdecode.blob_mail import decode_blob_header
from hxdecode.decompress import decode_store_record
from hxdecode.folder import decode_message_folder_reference, decode_rich_message_folder_reference
from hxdecode.mixed import MIXED_FORMAT, decode_mixed_header


def message_folder_pointer(record_id, payload, record_format):
    """Return the decoder's typed pointer fields for an archive consumer."""
    reference = (decode_message_folder_reference(record_id, payload) if record_format == MIXED_FORMAT
                 else decode_rich_message_folder_reference(payload, record_format))
    if reference:
        root, folder, offset = reference
        return {"account_root_id": root, "local_folder_id": folder, "pointer_offset": offset}
    return None


def iter_local_folder_objects(store, names):
    """Yield physical folder identities only for typed folder objects."""
    for record in store.iter_data_records():
        if len(record.raw_data) < 12:
            continue
        try:
            ident, data, _ = decode_store_record(store, record)
        except (ValueError, IndexError, struct.error, RuntimeError):
            continue
        names.add(data, record.slot_header.file_offset)
        if struct.unpack_from("<I", record.raw_data, 8)[0] != MIXED_FORMAT:
            continue
        header = decode_mixed_header(ident, data)
        if header and header.object_name == "folder" and header.account_root_id and ident:
            yield {"kind": "local_folder_object", "account_root_id": header.account_root_id, "local_folder_id": ident}
    for blob in iter_blob_decodes(store):
        if blob.payload is not None:
            names.add(blob.payload, blob.offset)
        decoded = decode_blob_header(blob)
        if decoded:
            ident, header = decoded
            if header.object_name == "folder" and header.account_root_id:
                yield {"kind": "local_folder_object", "account_root_id": header.account_root_id, "local_folder_id": ident}
