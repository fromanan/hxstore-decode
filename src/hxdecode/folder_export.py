"""Export decoded local Outlook folder identities and message pointers."""

import struct

from hxdecode.blob import decode_prefix_one_record_id, iter_blob_decodes
from hxdecode.blob_mail import decode_blob_header
from hxdecode.decompress import decode_store_record
from hxdecode.folder import (
    decode_message_folder_reference, decode_rich_message_folder_reference, iter_listed_folder_identities,
    iter_prefix_one_folder_identities,
)
from hxdecode.folder_names import FolderNameIndex
from hxdecode.mixed import MIXED_FORMAT, decode_mixed_header


def message_folder_pointer(record_id, payload, record_format):
    """Return the decoder's typed pointer fields for an archive consumer."""
    reference = (decode_message_folder_reference(record_id, payload) if record_format == MIXED_FORMAT
                 else decode_rich_message_folder_reference(payload, record_format))
    if reference:
        root, folder, offset = reference
        return {"account_root_id": root, "local_folder_id": folder, "pointer_offset": offset}
    return None


def _folder_listings(ident, payload, remote_ids, source_kind, offset):
    for root, local, identity, pointer, immutable in iter_listed_folder_identities(ident, payload, remote_ids):
        yield {
            "kind": "folder_listing", "source_kind": source_kind, "source_offset": offset,
            "account_root_id": root, "local_folder_id": local, "owner_id": ident,
            "observed_folder_id": identity.hex(), "pointer_offset": pointer,
            "immutable_id_offset": immutable, "listed_name": FolderNameIndex.label_after_id(payload, immutable),
        }


def iter_local_folder_objects(store, names, remote_ids):
    """Yield typed folder objects and decoded physical folder listing evidence."""
    strict_folders = set()
    non_folders = set()
    for record in store.iter_data_records():
        if len(record.raw_data) < 12:
            continue
        try:
            ident, data, status = decode_store_record(store, record)
        except (ValueError, IndexError, struct.error, RuntimeError):
            continue
        names.add(data, record.slot_header.file_offset)
        if struct.unpack_from("<I", record.raw_data, 8)[0] != MIXED_FORMAT:
            continue
        header = decode_mixed_header(ident, data)
        if header and header.object_name != "folder":
            non_folders.add((header.account_root_id, ident))
        if header and header.object_name == "folder" and header.account_root_id and ident:
            yield {"kind": "local_folder_object", "account_root_id": header.account_root_id, "local_folder_id": ident}
            if status in ("declared_length", "recovered_slot_tail"):
                strict_folders.add((header.account_root_id, ident))
                yield from _folder_listings(ident, data, remote_ids, "record_slot", record.slot_header.file_offset)
    for blob in iter_blob_decodes(store):
        if blob.payload is not None:
            names.add(blob.payload, blob.offset)
        if blob.status == "decoded" and blob.payload is not None:
            root = decode_prefix_one_record_id(blob.payload)
            if root:
                for local, identity, _ in iter_prefix_one_folder_identities(root, blob.payload, remote_ids):
                    yield {"kind": "prefix_folder_listing", "source_offset": blob.offset,
                           "account_root_id": root, "local_folder_id": local, "observed_folder_id": identity.hex()}
        decoded = decode_blob_header(blob)
        if decoded:
            ident, header = decoded
            if header.object_name != "folder":
                non_folders.add((header.account_root_id, ident))
            if header.object_name == "folder" and header.account_root_id:
                strict_folders.add((header.account_root_id, ident))
                yield {"kind": "local_folder_object", "account_root_id": header.account_root_id, "local_folder_id": ident}
                yield from _folder_listings(ident, blob.payload, remote_ids, "blob", blob.offset)
    for root, local in sorted(strict_folders - non_folders):
        yield {"kind": "strict_folder_object", "account_root_id": root, "local_folder_id": local}
