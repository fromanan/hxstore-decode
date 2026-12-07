"""Serialize corroborated mail from typed HxStore header blobs."""

from collections import Counter
import hashlib
import struct

from hxdecode.blob import iter_blob_decodes
from hxdecode.blob_mail import corroborate_blob_mail, decode_blob_header, meeting_message_class, select_blob_mail
from hxdecode.blob_body import decode_rich_blob_record_id, rich_blob_message_class
from hxdecode.body import (
    corroborate_body_hash_offset, extract_body_preview, extract_html_body, extract_inline_image_sources,
    has_closed_html, html_to_text, message_id_candidates, read_efm_body,
)
from hxdecode.extract import (
    decode_rich_message_times, extract_dotnet_timestamp, extract_email_fields, extract_utf16le_strings,
    suppress_identifier_subject,
)
from hxdecode.files import resolve_profile_file
from hxdecode.folder_export import message_folder_pointer
from hxdecode.mixed import MIXED_FORMAT
from hxdecode.quoted_export import decode_quote_evidence


def iter_typed_blob_mail(store, sync, slot_ids, slot_message_ids):
    """Export already corroborated blob mail, excluding competing slot identities."""
    def candidates():
        for blob in iter_blob_decodes(store):
            decoded = decode_blob_header(blob)
            if decoded and (candidate := corroborate_blob_mail(blob, *decoded, sync)):
                yield candidate

    for candidate in select_blob_mail(candidates(), slot_ids, slot_message_ids):
        yield _blob_mail_record(candidate.blob, candidate.record_id, candidate.message_id,
                                candidate.observation, sync, MIXED_FORMAT)


def _blob_mail_record(blob, record_id, message_id, observed, sync, record_format, external_body=None):
    payload = blob.payload
    metadata = observed.metadata
    strings = extract_utf16le_strings(payload)
    subtype = meeting_message_class(strings)
    if subtype:
        strings = ["IPM.Note" if value == subtype else value for value in strings]
    address, sender, subject = extract_email_fields(strings, record_format)
    if metadata.from_address:
        sender = metadata.from_name or (sender if address.casefold() == metadata.from_address.casefold() else "")
        address = metadata.from_address
    data = sync.data_observation(observed)
    subject = suppress_identifier_subject(
        strings, subject, metadata.internet_message_id, data.network_message_id if data else None,
    ) or metadata.subject
    inline = extract_html_body(payload)
    html = inline or external_body
    text = html_to_text(html) if html else extract_body_preview(strings, record_format)
    closed = bool(html and has_closed_html(html))
    quotes = decode_quote_evidence(html, text, data.full_body_fragment_bounds if data else ()) if closed else None
    return {
        "kind": "mail", "source_kind": "blob", "source_offset": blob.offset,
        "source_sha256": hashlib.sha256(payload).hexdigest(), "record_id": record_id, "record_format": record_format,
        "message_class": subtype or "IPM.Note",
        "folder": None, "folder_pointer": message_folder_pointer(record_id, payload, record_format),
        "sender_address": address, "sender_name": sender, "subject": subject,
        "display_time": observed.display_time.isoformat(), "body_text": text,
        "body_html": html, "body_closed_html": closed, "quote_evidence": quotes,
        "body_source": "inline" if inline else "efmdata" if external_body else "preview" if text else None,
        "inline_image_sources": extract_inline_image_sources(html) if html else {},
        "internet_message_id": message_id,
        "observed_sent_at": metadata.sent_at.isoformat() if metadata.sent_at else None,
        "folder_observation": {
            "account_id": observed.account_id, "item_id": observed.item_id, "folder_id": observed.folder_id,
            "name": observed.folder_name, "observed_at": observed.observed_at,
        },
    }


def iter_rich_blob_evidence(store, sync, slot_ids, slot_message_ids):
    """Export rich mail candidates with decoded hash and sync timestamp witnesses."""
    candidates = []
    counts = Counter()
    known_network_ids = {
        data.network_message_id for observed in sync.header_observations()
        if (data := sync.data_observation(observed)) and data.network_message_id
    }
    for blob in iter_blob_decodes(store):
        ident = decode_rich_blob_record_id(blob)
        if not ident:
            continue
        counts[ident] += 1
        payload = blob.payload
        strings = extract_utf16le_strings(payload)
        prefix = struct.unpack_from("<I", payload)[0]
        if rich_blob_message_class(prefix, strings) != "IPM.Note":
            continue
        html = extract_html_body(payload)
        if html and not has_closed_html(html):
            continue
        ids = list(message_id_candidates(strings))
        display = extract_dotnet_timestamp(payload)
        times = decode_rich_message_times(0x02B0, payload)
        if not ids or display is None or times is None:
            continue
        observed = sync.resolve_with_message_times(ids, times.sent_at, times.received_at, display)
        if observed is None or observed.display_time != display:
            continue
        display_match = sync.resolve(ids, display)
        if display_match is not None and display_match != observed:
            continue
        message_id = observed.metadata.internet_message_id
        if message_id not in ids:
            continue
        data = sync.data_observation(observed)
        if data is None:
            continue
        network_matches = bool(data.network_message_id and data.network_message_id in strings)
        exact_times = bool(not network_matches and html and times.sent_at != times.received_at
                           and not known_network_ids.intersection(strings))
        ordinary_hash = corroborate_body_hash_offset(0x02B0, payload, data.full_body_hash_key,
                                                     network_id_matches=network_matches)
        clock_hash = None if ordinary_hash is not None or not exact_times else corroborate_body_hash_offset(
            0x02B0, payload, data.full_body_hash_key, exact_message_times=True,
        )
        if ordinary_hash is None and clock_hash is None:
            continue
        external = None
        if not html and network_matches:
            paths = {path for token in strings if token.endswith(".dat")
                     if (path := resolve_profile_file(store.path.parent, token, "EFMData")) is not None}
            if len(paths) == 1:
                candidate = read_efm_body(next(iter(paths)))
                external = candidate if candidate and has_closed_html(candidate) else None
        if not html and not external:
            continue
        row = _blob_mail_record(blob, ident, message_id, observed, sync, 0x02B0, external_body=external)
        row.update({
            "kind": "rich_blob_candidate", "requires_folder_page": clock_hash is not None,
            "slot_record_id_conflict": ident in slot_ids, "slot_message_id_conflict": message_id in slot_message_ids,
        })
        candidates.append(row)

    for row in candidates:
        yield {**row, "physical_record_count": counts[row["record_id"]]}
