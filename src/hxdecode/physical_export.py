"""Export decoded physical records independently of archive ownership."""

import hashlib

from hxdecode.blob_body import decode_local_mail_message_id, rich_blob_message_class
from hxdecode.blob_mail import meeting_message_class
from hxdecode.body import (
    extract_html_body, extract_inline_image_sources, extract_unique_closed_html, has_closed_html, iter_efm_body_reference_locations,
    message_id_candidates, read_efm_body,
)
from hxdecode.extract import decode_rich_message_times, extract_utf16le_strings
from hxdecode.files import resolve_profile_file
from hxdecode.folder_export import message_folder_pointer
from hxdecode.mixed import MIXED_FORMAT, decode_mixed_message_times


def partial_slot_body(record, info, failure, *, has_typed_meeting):
    payload = info["decompressed"]
    strings = info["utf16_strings"]
    subtype = meeting_message_class(strings) if has_typed_meeting else None
    html = extract_html_body(payload) if "IPM.Note" in strings or subtype else extract_unique_closed_html(payload)
    if not html or not has_closed_html(html):
        return None
    ident, fmt = info["record_id"], info["format_type"]
    times = (decode_mixed_message_times(ident, payload) if fmt == MIXED_FORMAT
             else decode_rich_message_times(fmt, payload))
    return {
        "kind": "partial_slot_body", "source_offset": record.slot_header.file_offset,
        "local_record_id": ident, "record_format": fmt, "meeting_class_candidate": subtype,
        "decode_failure_reason": failure, "missing_bytes": max(0, info["size_b"] - 8) - len(payload),
        "formatted_html": html, "local_sent_at": times.sent_at.isoformat() if times and times.sent_at else None,
        "local_received_at": times.received_at.isoformat() if times and times.received_at else None,
        "message_id_candidates": sorted(message_id_candidates(strings)),
        "folder_pointer": message_folder_pointer(ident, payload, fmt),
    }


def physical_blob_body(blob, rich_id):
    payload = blob.payload
    if not rich_id or not payload:
        return None
    prefix = int.from_bytes(payload[:4], "little")
    strings = extract_utf16le_strings(payload)
    subtype = rich_blob_message_class(prefix, strings)
    html = extract_unique_closed_html(payload) if subtype else None
    if not html:
        return None
    return {
        "kind": "physical_blob_body", "source_offset": blob.offset, "local_record_id": rich_id,
        "payload_prefix": prefix, "message_class": subtype, "decoded_bytes": len(payload),
        "formatted_html": html, "body_sha256": hashlib.sha256(payload).hexdigest(),
        "primary_message_id": decode_local_mail_message_id(strings, allow_adjacent_pair=prefix == 3),
        "message_ids": sorted(message_id_candidates(strings)),
    }


def external_references(profile, source_kind, offset, payload, strings=None):
    for path, start, end in iter_efm_body_reference_locations(profile, payload):
        if strings is None:
            strings = extract_utf16le_strings(payload)
        yield {
            "kind": "external_body_reference", "source_kind": source_kind, "source_offset": offset,
            "relative_path": path.relative_to(profile).as_posix(), "path_byte_offset": start, "path_byte_length": end-start,
            "typed_mail": "IPM.Note" in strings or meeting_message_class(strings) is not None,
        }


def iter_external_body_artifacts(profile):
    for path in sorted(profile.glob("Files/*/*/EFMData/*.dat")):
        relative = path.relative_to(profile).as_posix()
        if resolve_profile_file(profile, "~/" + relative, "EFMData") != path or not path.is_file():
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        html = read_efm_body(path)
        if html and has_closed_html(html):
            yield {"kind": "external_body_artifact", "relative_path": relative, "stored_bytes": size,
                   "formatted_html": html, "inline_image_sources": extract_inline_image_sources(html)}
