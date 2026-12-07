"""Serialize corroborated mail from typed HxStore header blobs."""

import hashlib

from hxdecode.blob import iter_blob_decodes
from hxdecode.blob_mail import corroborate_blob_mail, decode_blob_header, meeting_message_class, select_blob_mail
from hxdecode.body import extract_body_preview, extract_html_body, extract_inline_image_sources, html_to_text
from hxdecode.extract import extract_email_fields, extract_utf16le_strings, suppress_identifier_subject
from hxdecode.mixed import MIXED_FORMAT


def iter_typed_blob_mail(store, sync, slot_ids, slot_message_ids):
    """Export already corroborated blob mail, excluding competing slot identities."""
    def candidates():
        for blob in iter_blob_decodes(store):
            decoded = decode_blob_header(blob)
            if decoded and (candidate := corroborate_blob_mail(blob, *decoded, sync)):
                yield candidate

    for candidate in select_blob_mail(candidates(), slot_ids, slot_message_ids):
        blob = candidate.blob
        payload = blob.payload
        observed = candidate.observation
        metadata = observed.metadata
        strings = extract_utf16le_strings(payload)
        if subtype := meeting_message_class(strings):
            strings = ["IPM.Note" if value == subtype else value for value in strings]
        address, sender, subject = extract_email_fields(strings, MIXED_FORMAT)
        if metadata.from_address:
            sender = metadata.from_name or (sender if address.casefold() == metadata.from_address.casefold() else "")
            address = metadata.from_address
        data = sync.data_observation(observed)
        subject = suppress_identifier_subject(
            strings, subject, metadata.internet_message_id, data.network_message_id if data else None,
        ) or metadata.subject
        html = extract_html_body(payload)
        text = html_to_text(html) if html else extract_body_preview(strings, MIXED_FORMAT)
        yield {
            "kind": "mail", "source_kind": "blob", "source_offset": blob.offset,
            "source_sha256": hashlib.sha256(payload).hexdigest(), "record_id": candidate.record_id,
            "folder": None, "sender_address": address, "sender_name": sender, "subject": subject,
            "display_time": observed.display_time.isoformat(), "body_text": text,
            "body_html": html, "body_source": "inline" if html else "preview" if text else None,
            "inline_image_sources": extract_inline_image_sources(html) if html else {},
            "internet_message_id": candidate.message_id,
            "observed_sent_at": metadata.sent_at.isoformat() if metadata.sent_at else None,
            "folder_observation": {
                "account_id": observed.account_id, "item_id": observed.item_id, "folder_id": observed.folder_id,
                "name": observed.folder_name, "observed_at": observed.observed_at,
            },
        }
