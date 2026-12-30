"""Serialize corroborated mail from typed HxStore header blobs."""

from collections import Counter, defaultdict
from dataclasses import replace
import hashlib
import json
import struct

from hxdecode.attachment import attachment_reference_evidence, iter_blob_attachment_references
from hxdecode.blob import (
    BlobDecode, decode_prefix_one_metadata_ids, decode_prefix_one_record_id, decode_repeated_blob_record_id, iter_blob_decodes, read_indexed_blob_payload,
)
from hxdecode.blob_mail import (
    corroborate_blob_mail, corroborate_mixed_header_rich_times, decode_blob_header, meeting_message_class,
)
from hxdecode.blob_body import (
    OUT_OF_OFFICE_CLASS, corroborate_rich_blob_envelope, corroborate_rich_meeting_reference, decode_blob_body_reference,
    decode_repeated_body_reference, decode_rich_blob_record_id, rich_blob_message_class,
)
from hxdecode.body import (
    corroborate_body_hash_offset, extract_body_preview, extract_html_body, extract_inline_image_sources, extract_unique_closed_html,
    has_closed_html, html_to_text, message_id_candidates, read_efm_body,
)
from hxdecode.body_export import recover_body_evidence
from hxdecode.cola_index import iter_index_nodes
from hxdecode.constants import SLOT_SIZE
from hxdecode.index_links import INDEX_LENGTH_ADJUSTMENT, IndexRejection, IndexTarget, iter_index_entry_checks, iter_verified_index_links
from hxdecode.extract import (
    decode_rich_message_times, extract_dotnet_timestamp, extract_email_fields, extract_utf16le_strings,
    suppress_identifier_subject,
)
from hxdecode.files import resolve_profile_file
from hxdecode.folder_export import message_folder_pointer
from hxdecode.mixed import MIXED_FORMAT, decode_mixed_message_times
from hxdecode.quoted_export import decode_quote_evidence


def iter_typed_blob_evidence(store, sync, slot_ids, slot_message_ids, blob_bodies, *, indexed_body_offsets, rich_body_offsets):
    """Export typed headers and the decoded fields needed to distinguish slot mentions."""
    for blob in iter_blob_decodes(store):
        decoded = decode_blob_header(blob)
        candidate = corroborate_blob_mail(blob, *decoded, sync) if decoded else None
        if candidate is None:
            continue
        record_id, mid, observation = candidate.record_id, candidate.message_id, candidate.observation
        row = _blob_mail_record(blob, record_id, mid, observation, sync, MIXED_FORMAT)
        row["repeated_body_record_pointer"] = decode_repeated_body_reference(record_id, blob.payload)
        conflict = mid in slot_message_ids
        witness = _typed_slot_mention_witness(record_id, blob.payload, mid, observation, sync) if conflict else None
        yield {
            **row, "kind": "typed_blob_candidate", "slot_record_id_conflict": record_id in slot_ids,
            "slot_message_id_conflict": conflict, "slot_mention_witness": witness,
        }
        if evidence := recover_body_evidence(
            blob_bodies, store.path.parent, row, [mid], indexed_offsets=indexed_body_offsets,
            rich_offsets=rich_body_offsets, observation=observation,
            state=sync.data_observation(observation), local_times=decode_mixed_message_times(record_id, blob.payload),
        ):
            yield evidence



def _typed_slot_mention_witness(record_id, payload, mid, observation, sync):
    if not decode_blob_body_reference(record_id, payload):
        return None
    strings = extract_utf16le_strings(payload)
    if "IPM.Note" not in strings or message_id_candidates(strings) != {mid}:
        return None
    evidence = corroborate_mixed_header_rich_times(record_id, payload, [mid], sync)
    if not evidence or evidence[0] != observation:
        return None
    sender, name, subject = extract_email_fields(strings, MIXED_FORMAT)
    preview = extract_body_preview(strings, MIXED_FORMAT)
    metadata = observation.metadata
    if (not sender or not subject or not preview.strip()
            or (metadata.from_address and metadata.from_address.casefold() != sender.casefold())
            or (metadata.subject and metadata.subject != subject)):
        return None
    _, times = evidence
    return {
        "sender_address": sender, "sender_name": name, "subject": subject, "preview": preview,
        "sent_at": times.sent_at.isoformat(), "received_at": times.received_at.isoformat(),
    }


def _blob_mail_record(blob, record_id, message_id, observed, sync, record_format, external_body=None, *, subtype=None):
    payload = blob.payload
    metadata = observed.metadata
    strings = extract_utf16le_strings(payload)
    subtype = subtype or meeting_message_class(strings)
    if subtype:
        strings = ["IPM.Note" if value == subtype else value for value in strings]
    address, sender, subject = extract_email_fields(strings, record_format)
    if metadata.from_address:
        sender = metadata.from_name or (sender if address.casefold() == metadata.from_address.casefold() else "")
        address = metadata.from_address
    data = sync.data_observation(observed)
    automatic_reply_title = (subject or metadata.subject) if subtype == OUT_OF_OFFICE_CLASS else None
    subject = suppress_identifier_subject(
        strings, subject, metadata.internet_message_id, data.network_message_id if data else None,
    ) or metadata.subject
    inline = extract_html_body(payload)
    html = inline or external_body
    text = html_to_text(html) if html else extract_body_preview(strings, record_format)
    closed = bool(html and has_closed_html(html))
    local_times = decode_mixed_message_times(record_id, payload) if record_format == MIXED_FORMAT else None
    quotes = decode_quote_evidence(html, text, data.full_body_fragment_bounds if data else ()) if closed else None
    return {
        "kind": "mail", "source_kind": "blob", "source_offset": blob.offset,
        "source_sha256": hashlib.sha256(payload).hexdigest(), "record_id": record_id, "record_format": record_format,
        "message_class": subtype or "IPM.Note",
        "folder": None, "folder_pointer": message_folder_pointer(record_id, payload, record_format),
        "sender_address": address, "sender_name": sender, "subject": subject,
        "automatic_reply_title": automatic_reply_title,
        "display_time": observed.display_time.isoformat(), "body_text": text,
        "body_html": html, "body_closed_html": closed, "quote_evidence": quotes,
        "body_record_pointer": decode_blob_body_reference(record_id, payload) if record_format == MIXED_FORMAT else None,
        "body_source_record_id": record_id if html else None,
        "message_id_candidates": [message_id],
        "local_sent_at": local_times.sent_at.isoformat() if local_times and local_times.sent_at else None,
        "local_received_at": local_times.received_at.isoformat() if local_times and local_times.received_at else None,
        "body_source": "inline" if inline else "efmdata" if external_body else "preview" if text else None,
        "inline_image_sources": extract_inline_image_sources(html) if html else {},
        "internet_message_id": message_id,
        "observed_sent_at": metadata.sent_at.isoformat() if metadata.sent_at else None,
        "folder_observation": {
            "account_id": observed.account_id, "item_id": observed.item_id, "folder_id": observed.folder_id,
            "name": observed.folder_name, "observed_at": observed.observed_at,
        },
    }


def _rich_index_evidence(store, slot_targets):
    nodes = list(iter_index_nodes(store))
    targets = list(slot_targets)
    for blob in iter_blob_decodes(store):
        if not blob.payload:
            continue
        decoded = decode_blob_header(blob)
        ident = decoded[0] if decoded else decode_rich_blob_record_id(blob)
        if ident is None and blob.status == "decoded":
            ident = decode_prefix_one_record_id(blob.payload) or decode_repeated_blob_record_id(blob.payload)
        targets.append(IndexTarget(blob.offset, "blob", blob.compressed_size, ident))
    locations = defaultdict(set)
    verified = set()
    for link in iter_verified_index_links(nodes, targets):
        if link.target.kind == "blob":
            locations[link.index_record_id].add(link.target.file_offset)
            if link.verification == "address_size_and_record_id":
                verified.add(link.index_record_id)
    return (
        {(offset, ident) for ident, offsets in locations.items() if ident in verified and len(offsets) == 1
         for offset in offsets},
        {entry.key * SLOT_SIZE for node in nodes for entry in node.entries},
        {entry.size_word_b for node in nodes for entry in node.entries},
    )


def iter_rich_blob_evidence(store, sync, slot_targets, slot_ids, slot_message_ids):
    """Export rich mail with independently decoded index, time, and envelope witnesses."""
    candidates = []
    counts = Counter()
    indexed, index_addresses, index_ids = _rich_index_evidence(store, slot_targets)
    known_network_ids = {
        data.network_message_id for observed in sync.header_observations()
        if (data := sync.data_observation(observed)) and data.network_message_id
    }
    for blob in iter_blob_decodes(store):
        ident = decode_rich_blob_record_id(blob)
        if not ident:
            continue
        counts[ident] += 1
        has_index = (blob.offset, ident) in indexed
        if not has_index and ident in slot_ids:
            continue
        payload = blob.payload
        strings = extract_utf16le_strings(payload)
        subtype = rich_blob_message_class(struct.unpack_from("<I", payload)[0], strings)
        if not subtype:
            continue
        html = extract_html_body(payload)
        if html and not has_closed_html(html):
            continue
        ids = sorted(message_id_candidates(strings))
        display = extract_dotnet_timestamp(payload)
        times = decode_rich_message_times(0x02B0, payload)
        if not ids or times is None:
            continue
        observed = sync.resolve_with_message_times(ids, times.sent_at, times.received_at, display)
        requires_folder_bridge = display is None and len(ids) == 1
        alternate = False
        if not requires_folder_bridge and (observed is None or observed.display_time != display):
            observed = sync.resolve_with_message_times(ids, times.sent_at, times.received_at) if html else None
            alternate = observed is not None
        if observed is None or (requires_folder_bridge and (len(ids) != 1 or not html or subtype != "IPM.Note")):
            continue
        display_match = sync.resolve(ids, display)
        if display_match is not None and display_match != observed:
            continue
        message_id = observed.metadata.internet_message_id
        if message_id not in ids:
            continue
        state = sync.data_observation(observed)
        network = state.network_message_id if state else None
        body_hash = state.full_body_hash_key if state else None
        network_matches = bool(network and network in strings)
        if alternate and not network_matches:
            continue
        if display is None and not requires_folder_bridge and (
            not network_matches or strings.count(network) != 1 or known_network_ids.intersection(strings) != {network}
        ):
            continue
        if requires_folder_bridge and (
            not network_matches or strings.count(network) != 1 or not body_hash
            or known_network_ids.intersection(strings) != {network}
            or not message_folder_pointer(ident, payload, 0x02B0)
        ):
            continue
        meeting = subtype.startswith("IPM.Schedule.")
        calendar_match = (subtype == "IPM.Schedule.Meeting.Request" and not network and not body_hash
                          and corroborate_rich_meeting_reference(payload, sync.meeting_reference(observed)))
        if subtype != "IPM.Note" and not calendar_match and (not html or not network_matches):
            continue
        exact_times = bool(display == observed.display_time and not network_matches and html and times.sent_at != times.received_at
                           and (subtype == "IPM.Note" or calendar_match) and not known_network_ids.intersection(strings))
        envelope_only = not network and not body_hash
        mail_strings = ["IPM.Note" if value == subtype else value for value in strings] if calendar_match else strings
        sender, _, subject = extract_email_fields(mail_strings, 0x02B0)
        requires_exact_times = False
        if envelope_only:
            if not exact_times or (not has_index and (
                blob.offset in index_addresses or ident in index_ids
                or not corroborate_rich_blob_envelope(payload, strings, message_id, times.received_at, message_class=subtype)
            )):
                continue
            metadata = observed.metadata
            if (not sender or not subject
                    or (metadata.from_address and metadata.from_address.casefold() != sender.casefold())
                    or (metadata.subject and metadata.subject != subject)):
                continue
        elif corroborate_body_hash_offset(
            0x02B0, payload, body_hash, network_id_matches=network_matches, meeting_blob=meeting,
        ) is None:
            if not exact_times or corroborate_body_hash_offset(
                0x02B0, payload, body_hash, network_id_matches=network_matches,
                meeting_blob=meeting, exact_message_times=True,
            ) is None:
                continue
            requires_exact_times = True
        external = None
        source_file = None
        if not html and network_matches and sender and subject:
            paths = {path for token in strings if token.endswith(".dat")
                     if (path := resolve_profile_file(store.path.parent, token, "EFMData")) is not None}
            if len(paths) == 1:
                path = next(iter(paths))
                candidate = read_efm_body(path)
                if candidate and has_closed_html(candidate):
                    external = candidate
                    source_file = path.relative_to(store.path.parent.resolve()).as_posix()
        if not html and not external:
            continue
        row = _blob_mail_record(blob, ident, message_id, observed, sync, 0x02B0, external_body=external,
                                subtype=subtype if subtype != "IPM.Note" else None)
        if display:
            row["display_time"] = display.isoformat()
        signature = hashlib.sha256(json.dumps([ident, strings, html, source_file, external]).encode()).hexdigest()
        row.update({
            "kind": "rich_blob_candidate",
            "requires_folder_page": envelope_only or requires_exact_times or subtype != "IPM.Note" or alternate or requires_folder_bridge,
            "requires_folder_bridge": requires_folder_bridge,
            "slot_message_id_conflict": message_id in slot_message_ids,
            "indexed": has_index, "envelope_only": envelope_only,
            "unique_item_required": requires_folder_bridge or calendar_match or (envelope_only and not has_index),
            "duplicate_signature": signature, "message_id_candidates": ids,
            "local_sent_at": times.sent_at.isoformat(), "local_received_at": times.received_at.isoformat(),
            "local_sender": sender, "local_subject": subject, "body_source_file": source_file,
        })
        candidates.append(row)

    for row in candidates:
        yield {**row, "physical_record_count": counts[row["record_id"]]}


def iter_overlap_body_evidence(store, sync, slot_targets, *, include_inventory=False):
    """Export bounded overlap metadata and independently supported bodies."""
    nodes = list(iter_index_nodes(store))
    entries = {node.file_offset: node.entries for node in nodes}
    targets = list(slot_targets)
    overlaps = []
    for blob in iter_blob_decodes(store):
        if blob.status == "overlaps_non_blob" and blob.overlap_has_declared_length:
            overlaps.append(blob)
        elif blob.status == "decoded":
            targets.append(IndexTarget(blob.offset, "blob", blob.compressed_size, None))
    indexed = set()
    for result in iter_index_entry_checks(nodes, targets):
        if isinstance(result, IndexRejection) and result.reason == "address_not_decoded":
            entry = entries[result.node_offset][result.entry_number]
            if entry.size_word_b:
                indexed.add((entry.key * SLOT_SIZE, entry.size_word_a, entry.size_word_b))
    recognized = defaultdict(set)
    for offset, span, record_id in sorted(indexed):
        payload = read_indexed_blob_payload(store, offset, span)
        if not payload or record_id not in (decode_repeated_blob_record_id(payload), decode_prefix_one_record_id(payload)):
            continue
        recognized[offset].add(record_id)
        if row := _overlap_body_witness(sync, offset, record_id, payload, indexed=True):
            yield row
    for blob in overlaps:
        payload = read_indexed_blob_payload(store, blob.offset, blob.compressed_size + INDEX_LENGTH_ADJUSTMENT)
        if not payload or len(payload) != blob.declared_size:
            continue
        if include_inventory:
            bounded_id = decode_prefix_one_record_id(payload) or decode_repeated_blob_record_id(payload)
            yield {
                "kind": "bounded_blob_decode", "source_offset": blob.offset, "decoded_bytes": len(payload),
                "record_id": bounded_id, "has_closed_html": bool(extract_unique_closed_html(payload)),
                "index_corroborated": recognized.get(blob.offset) == {bounded_id},
            }
        if metadata := decode_prefix_one_metadata_ids(payload):
            record_id, target_id = metadata
            yield {
                "kind": "overlap_metadata_reference",
                "source_offset": blob.offset,
                "record_id": record_id,
                "target_record_id": target_id,
                "compressed_bytes": blob.compressed_size,
                "decoded_bytes": len(payload),
            }
        if blob.offset in recognized:
            continue
        decoded = BlobDecode(blob.offset, blob.compressed_size, blob.declared_size, "decoded", payload)
        if record_id := decode_rich_blob_record_id(decoded):
            if row := _overlap_body_witness(sync, blob.offset, record_id, payload, indexed=False):
                profile = store.path.parent.resolve()
                row["attachment_references"] = [
                    attachment_reference_evidence(replace(reference, record_id=record_id), "blob", profile)
                    for reference in iter_blob_attachment_references(profile, decoded)
                ]
                yield row


def _overlap_body_witness(sync, offset, record_id, payload, *, indexed):
    strings = extract_utf16le_strings(payload)
    if "IPM.Note" not in strings or (not indexed and rich_blob_message_class(struct.unpack_from("<I", payload)[0], strings) != "IPM.Note"):
        return None
    ids = sorted(message_id_candidates(strings))
    times = decode_rich_message_times(0x02B0, payload)
    display = extract_dotnet_timestamp(payload)
    if not times or not display or not ids:
        return None
    observed = sync.resolve_with_message_times(ids, times.sent_at, times.received_at, display)
    if not observed:
        return None
    state = sync.data_observation(observed)
    if not state or not state.network_message_id or state.network_message_id not in strings:
        return None
    if corroborate_body_hash_offset(0x02B0, payload, state.full_body_hash_key, network_id_matches=indexed) is None:
        return None
    sender, _, _ = extract_email_fields(strings, 0x02B0)
    mid = observed.metadata.internet_message_id
    if not mid or (not indexed and (
        not sender or display != observed.display_time or times.sent_at == times.received_at
        or sync.resolve(ids, display) not in (None, observed)
        or not corroborate_rich_blob_envelope(payload, strings, mid, times.received_at)
    )):
        return None
    html = extract_html_body(payload)
    if not html or not has_closed_html(html) or not (text := html_to_text(html)):
        return None
    return {
        "kind": "overlap_body_witness", "blob_offset": offset, "body_record_id": record_id,
        "body_source": "indexed_overlap_blob" if indexed else "corroborated_overlap_blob",
        "account_id": observed.account_id, "item_id": observed.item_id, "message_id": mid,
        "sender": sender, "display_at": display.isoformat(), "body_html": html, "body_text": text,
        "inline_sources": extract_inline_image_sources(html),
        "quote_evidence": decode_quote_evidence(html, text, state.full_body_fragment_bounds),
    }
