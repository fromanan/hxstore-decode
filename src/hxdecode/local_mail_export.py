"""Serialize local mail and typed metadata witnesses for archive consumers."""

from collections import defaultdict
import hashlib
import re

from hxdecode.blob import (
    decode_prefix_one_metadata_ids, decode_prefix_one_record_id, decode_repeated_blob_record_id, iter_blob_decodes,
)
from hxdecode.blob_body import (
    OUT_OF_OFFICE_CLASS, decode_local_mail_message_id, decode_rich_blob_record_id, decode_prefix_zero_mail_subject,
    corroborate_rich_blob_envelope, corroborate_rich_meeting_reference, rich_blob_message_class,
    decode_prefix_two_mail_subject, decode_prefix_two_dual_id_subject, decode_prefix_two_pre_id_subject,
)
from hxdecode.blob_mail import decode_blob_header, decode_prefix_five_meeting_body, meeting_message_class
from hxdecode.body import (
    extract_html_body, extract_inline_image_sources, extract_unique_closed_html, has_closed_html, html_to_text,
    message_id_candidates,
)
from hxdecode.extract import (
    decode_rich_message_times, extract_dotnet_timestamp, extract_email_fields, extract_utf16le_strings,
    suppress_identifier_subject,
)
from hxdecode.folder_export import message_folder_pointer
from hxdecode.mixed import MIXED_FORMAT
from hxdecode.quoted_export import decode_quote_evidence
from hxdecode.physical_export import external_references, physical_blob_body


def iter_local_mail_evidence(store, sync, *, include_inventory=False):
    profile = store.path.parent.resolve()
    calendar_headers = defaultdict(list)
    for observation in sync.header_observations():
        reference = sync.meeting_reference(observation)
        if reference and observation.metadata.internet_message_id:
            calendar_headers[observation.metadata.internet_message_id].append((observation, reference))
    for blob in iter_blob_decodes(store):
        payload = blob.payload
        complete = blob.status == "decoded" and payload is not None
        decoded = decode_blob_header(blob) if complete else None
        rich_id = decode_rich_blob_record_id(blob) if complete else None
        record_id = (decoded[0] if decoded else rich_id or decode_prefix_one_record_id(payload)
                     or decode_repeated_blob_record_id(payload)) if payload is not None else blob.prefix_record_id
        if include_inventory:
            yield {
                "kind": "physical_inventory", "source_kind": "blob", "source_offset": blob.offset,
                "record_id": record_id, "record_format": MIXED_FORMAT if decoded else None,
                "object_type": decoded[1].object_type if decoded else None,
                "decode_status": blob.status, "complete": complete, "compressed_bytes": blob.compressed_size,
                "declared_bytes": blob.declared_size,
                "decoded_bytes": len(payload) if payload is not None else blob.decoded_prefix_bytes,
                "failure_reason": blob.failure_reason, "compressed_bytes_remaining": blob.compressed_bytes_remaining,
            }
        if not complete:
            continue
        yield from _blob_subject_witnesses(blob.offset, payload)
        yield from external_references(profile, "blob", blob.offset, payload)
        if evidence := physical_blob_body(blob, rich_id):
            yield evidence
        if rich_id and calendar_headers:
            yield from _calendar_body_witnesses(blob.offset, rich_id, payload, sync, calendar_headers)
        if not record_id:
            continue
        metadata = decode_prefix_one_metadata_ids(payload)
        yield {
            "kind": "physical_record_identity", "source_kind": "blob", "source_offset": blob.offset,
            "record_id": record_id, "complete": True,
            "metadata_reference_id": metadata[1] if metadata and metadata[0] == record_id else None,
        }
        if meeting := meeting_body_evidence(sync, "blob", blob.offset, record_id, 0x02B0, payload, payload):
            yield meeting
        if candidate := _local_mail_candidate(blob, record_id, rich_id):
            yield candidate


def _calendar_body_witnesses(offset, record_id, payload, sync, headers):
    if not payload.startswith(b"\x04\0\0\0"):
        return
    fields = extract_utf16le_strings(payload)
    message_class = rich_blob_message_class(4, fields)
    if message_class != "IPM.Schedule.Meeting.Request":
        return
    mids = headers.keys() & set(fields)
    if not mids:
        return
    clocks = decode_rich_message_times(0x02B0, payload)
    display = extract_dotnet_timestamp(payload)
    if not clocks or not clocks.sent_at or not clocks.received_at or not display or clocks.sent_at == clocks.received_at:
        return
    envelope = ["IPM.Note" if value == message_class else value for value in fields]
    sender, _, _ = extract_email_fields(envelope, 0x02B0)
    html = extract_html_body(payload)
    if not sender or not html or not has_closed_html(html) or not (text := html_to_text(html)):
        return
    for mid in sorted(mids):
        if not corroborate_rich_blob_envelope(payload, fields, mid, clocks.received_at, message_class=message_class):
            continue
        for observation, reference in headers[mid]:
            meta = observation.metadata
            state = sync.data_observation(observation)
            received = state.received_at if state and state.received_at else meta.received_at
            if ((clocks.sent_at, clocks.received_at, display) != (meta.sent_at, received, observation.display_time)
                    or not corroborate_rich_meeting_reference(payload, reference)):
                continue
            yield {
                "kind": "calendar_body_witness", "blob_offset": offset, "body_record_id": record_id,
                "account_id": observation.account_id, "item_id": observation.item_id, "message_id": mid,
                "sender": sender, "sent_at": clocks.sent_at.isoformat(), "display_at": display.isoformat(),
                "body_html": html, "body_text": text, "inline_sources": extract_inline_image_sources(html),
                "quote_evidence": decode_quote_evidence(html, text, state.full_body_fragment_bounds if state else ()),
            }


def _blob_subject_witnesses(offset, payload):
    prefix = payload[:4]
    if prefix not in (bytes(4), b"\x02\0\0\0"):
        return
    clocks = decode_rich_message_times(0x02B0, payload)
    if not clocks or not clocks.sent_at or not clocks.received_at:
        return
    pointer = message_folder_pointer(0, payload, 0x02B0)
    if not pointer:
        return
    fields = extract_utf16le_strings(payload)
    _, _, envelope_subject = extract_email_fields(fields, 0x02B0) if prefix == bytes(4) else ("", "", None)
    network = fields[2] if len(fields) > 2 else None
    for message_id in sorted(message_id_candidates(fields)):
        if prefix == bytes(4):
            layouts = (
                ("prefix_zero", decode_prefix_zero_mail_subject(payload, message_id, strings=fields), None),
                ("pre_id_witness", envelope_subject, None),
            )
        else:
            layouts = (
                ("prefix_two", decode_prefix_two_mail_subject(payload, message_id, strings=fields), None),
                ("dual_id", decode_prefix_two_dual_id_subject(payload, message_id, network, strings=fields), network),
                ("pre_id", decode_prefix_two_pre_id_subject(payload, message_id, network, strings=fields), network),
            )
        for layout, subject, network_id in layouts:
            if subject:
                yield {
                    "kind": "blob_subject_witness", "layout": layout, "source_offset": offset, "subject": subject,
                    "internet_message_id": message_id, "network_message_id": network_id,
                    **pointer, "sent_at": clocks.sent_at.isoformat(), "received_at": clocks.received_at.isoformat(),
                }


def meeting_body_evidence(sync, source_kind, offset, record_id, fmt, raw, payload):
    body = decode_prefix_five_meeting_body(payload, record_id, slot_format=fmt if source_kind == "record_slot" else None)
    if body is None:
        return None
    pointer = message_folder_pointer(record_id, payload, fmt)
    if not pointer or (pointer["account_root_id"], pointer["local_folder_id"]) != (body.account_root_id, body.folder_id):
        return None
    observation = sync.resolve_with_message_times([body.message_id], body.sent_at, body.received_at, body.display_at)
    state = sync.data_observation(observation) if observation else None
    metadata = observation.metadata if observation else None
    witness = body.sender_witness
    sender, name = (witness.address, witness.name) if witness else ("", "")
    local_envelope = None
    if source_kind == "record_slot" and observation is None:
        fields = ["IPM.Note" if value == body.message_class else value for value in extract_utf16le_strings(payload)]
        local_address, local_name, local_subject = extract_email_fields(fields, fmt)
        if local_address and local_subject:
            local_envelope = {"sender_address": local_address, "sender_name": local_name, "subject": local_subject}
    if metadata and metadata.from_address:
        name = metadata.from_name or (name if metadata.from_address.casefold() == sender.casefold() else "")
        sender = metadata.from_address
    text = html_to_text(body.html)
    return {
        "kind": "meeting_body_candidate", "source_kind": source_kind, "source_offset": offset,
        "source_sha256": hashlib.sha256(raw).hexdigest(), "record_id": record_id, "record_format": fmt,
        "message_class": body.message_class, "folder": None, "folder_pointer": pointer,
        "sender_address": sender, "sender_name": name, "subject": None, "local_envelope": local_envelope,
        "display_time": body.display_at.isoformat(), "local_sent_at": body.sent_at.isoformat(),
        "local_received_at": body.received_at.isoformat(), "body_text": text,
        "body_html": body.html, "body_closed_html": True, "body_source": "verified_prefix_five_meeting_blob",
        "inline_image_sources": extract_inline_image_sources(body.html),
        "quote_evidence": decode_quote_evidence(body.html, text, state.full_body_fragment_bounds if state else ()),
        "observed_sent_at": metadata.sent_at.isoformat() if metadata and metadata.sent_at else None,
        "internet_message_id": body.message_id if observation else None, "message_id_candidates": [body.message_id],
        "folder_observation": {
            "account_id": observation.account_id, "item_id": observation.item_id, "folder_id": observation.folder_id,
            "name": observation.folder_name, "observed_at": observation.observed_at,
        } if observation else None,
    }


def _local_mail_candidate(blob, record_id, rich_id):
    payload = blob.payload
    meeting = decode_prefix_five_meeting_body(payload, record_id)
    prefix_two = payload.startswith(b"\x02\0\0\0")
    if meeting is None and (rich_id != record_id or (not prefix_two and not payload.startswith(b"\x03\0\0\0"))):
        return None
    strings = extract_utf16le_strings(payload)
    if prefix_two and (OUT_OF_OFFICE_CLASS in strings or meeting_message_class(strings)):
        return None
    message_id = meeting.message_id if meeting else decode_local_mail_message_id(strings, allow_adjacent_pair=not prefix_two)
    pointer = message_folder_pointer(record_id, payload, 0x02B0)
    if not message_id or not pointer:
        return None
    if meeting:
        times, display, html = meeting, meeting.display_at, meeting.html
        if extract_inline_image_sources(html):
            return None
        witness = meeting.sender_witness
        sender, name, subject = (witness.address if witness else ""), (witness.name if witness else ""), ""
    else:
        times = decode_rich_message_times(0x02B0, payload)
        display = extract_dotnet_timestamp(payload)
        sender, name, subject = extract_email_fields(strings, 0x02B0)
        if not prefix_two and (not re.fullmatch(r"[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+", sender)
                               or not subject or strings.count(subject) < 2):
            return None
        html = extract_unique_closed_html(payload)
    if not (display and times and times.sent_at and times.received_at and times.sent_at <= times.received_at and html):
        return None
    text = html_to_text(html)
    return {
        "kind": "local_mail_candidate", "source_kind": "blob", "source_offset": blob.offset,
        "source_sha256": hashlib.sha256(payload).hexdigest(), "record_id": record_id, "record_format": 0x02B0,
        "message_class": meeting.message_class if meeting else "IPM.Note",
        "folder": None, "folder_pointer": pointer, "folder_observation": None,
        "sender_address": None if prefix_two else sender, "sender_name": None if prefix_two else name,
        "subject": None if prefix_two else suppress_identifier_subject(strings, subject),
        "local_subject": subject, "prefix_two": prefix_two,
        "display_time": display.isoformat(), "local_sent_at": times.sent_at.isoformat(),
        "local_received_at": times.received_at.isoformat(), "observed_sent_at": None,
        "body_text": text, "body_html": html, "body_closed_html": True,
        "body_source": "verified_prefix_five_meeting_blob" if meeting else "inline",
        "quote_evidence": decode_quote_evidence(html, text, ()),
        "inline_image_sources": extract_inline_image_sources(html),
        "internet_message_id": None, "message_id_candidates": [message_id],
        "local_primary_message_id": decode_local_mail_message_id(strings, allow_adjacent_pair=False),
    }
