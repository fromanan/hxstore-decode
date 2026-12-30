"""Serialize corroborated body candidates for an archive consumer."""

from collections import defaultdict
from datetime import datetime
from html import unescape

from hxdecode.blob import iter_blob_decodes
from hxdecode.blob_body import BlobBodyIndex, decode_rich_blob_record_id
from hxdecode.body import extract_inline_image_sources, has_closed_html, html_to_text
from hxdecode.cola_index import iter_index_nodes
from hxdecode.index_links import IndexTarget, iter_verified_index_links
from hxdecode.quoted_export import decode_quote_evidence


def build_body_index(store):
    index = BlobBodyIndex()
    targets = []
    rich_offsets = defaultdict(set)
    for blob in iter_blob_decodes(store):
        index.add(blob)
        index.add_external_references(blob, store.path.parent)
        if blob.payload:
            record_id = decode_rich_blob_record_id(blob)
            targets.append(IndexTarget(blob.offset, "blob", blob.compressed_size, record_id))
            if record_id:
                rich_offsets[record_id].add(blob.offset)
    indexed = defaultdict(set)
    verified = defaultdict(set)
    for link in iter_verified_index_links(iter_index_nodes(store), targets):
        indexed[link.index_record_id].add(link.target.file_offset)
        if link.verification == "address_size_and_record_id":
            verified[link.index_record_id].add(link.target.file_offset)
    return index, {record_id: offsets for record_id, offsets in verified.items() if indexed[record_id] == offsets}, rich_offsets


def recover_body_evidence(index, profile, row, message_ids, *, indexed_offsets=None, rich_offsets=None, observation=None, state=None, local_times=None):
    """Return the first independently corroborated body for a preview record."""
    if row["body_closed_html"] and row["body_source"] not in (None, "preview"):
        return None
    display = datetime.fromisoformat(row["display_time"]) if row["display_time"] else None
    preview = row["body_text"]
    mid = row["internet_message_id"]
    ids = frozenset(message_ids)
    metadata = observation.metadata if observation else None
    observed_times = (metadata.sent_at, (state.received_at if state and state.received_at else metadata.received_at)) if metadata else (None, None)
    body = index.resolve(mid, display) if mid and display else None
    source = "blob_body"
    body_record_id = None
    pointer = row.get("body_record_pointer")
    if body is None and indexed_offsets and pointer:
        offsets = indexed_offsets.get(pointer, set())
        body = index.resolve_indexed(offsets, display, mid, ids, preview or "")
        if body is None and len(offsets) == 1 and mid and state and state.network_message_id and state.full_body_hash_key and all(observed_times):
            body = index.resolve_network_body(
                mid, state.network_message_id, state.full_body_hash_key, display, *observed_times,
                indexed_offsets=offsets, message_class=row["message_class"],
            )
        if body:
            source = "indexed_blob_body"
            body_record_id = pointer
    if body is None and pointer and rich_offsets and mid and display and preview and all(observed_times):
        targets = rich_offsets.get(pointer, ())
        if len(targets) == 1:
            body = index.resolve_referenced_meeting_body(
                next(iter(targets)), row["message_class"], mid, display, *observed_times, preview,
            )
            if body:
                source = "timed_blob_body"
                body_record_id = pointer
    if body is None and preview and display:
        body = index.resolve_preview(ids, display, preview, mid)
        source = "preview_matched_blob"
    if body is None and preview and display:
        body = index.resolve_external_preview(profile, ids, display, preview, mid)
        source = "external_blob_body"
    if body is None and preview and mid:
        for sent, received in (observed_times, (local_times.sent_at, local_times.received_at) if local_times else (None, None)):
            if sent and received:
                body = index.resolve_by_message_times(ids, sent, received, preview, mid, display_time=display)
                if body:
                    source = "timed_blob_body"
                    break
    if body is None and mid and display and state and state.network_message_id and state.full_body_hash_key and all(observed_times):
        body = index.resolve_network_body(
            mid, state.network_message_id, state.full_body_hash_key, display, *observed_times, message_class=row["message_class"],
        )
        source = "network_matched_blob"
    if body is None and mid and preview and state and state.full_body_hash_key:
        body = index.resolve_by_body_hash(mid, state.full_body_hash_key, preview)
        source = "hash_matched_blob"
    repeated = row.get("repeated_body_record_pointer")
    if body is None and repeated and rich_offsets and preview:
        primary = mid or row.get("local_primary_message_id")
        if primary and primary in ids:
            body = index.resolve_repeated_reference(rich_offsets.get(repeated, set()), primary, preview)
            if body:
                source = "repeated_reference_blob_body"
                body_record_id = repeated
    if body is None:
        return None
    html = body.html
    text = html_to_text(html)
    complete = has_closed_html(html)
    if not text:
        return None
    if row["body_html"] and not row["body_closed_html"]:
        prefix = " ".join(unescape(preview or "").casefold().split())
        if not complete or len(prefix) < 40 or not " ".join(unescape(text).casefold().split()).startswith(prefix):
            return None
    return {
        "kind": "linked_mail_body", "source_offset": row["source_offset"], "source_sha256": row["source_sha256"],
        "body_source": source, "body_source_blob_offset": body.offset,
        "body_source_record_id": body_record_id,
        "body_source_file": body.source_file,
        "body_text": text, "body_html": html, "body_closed_html": complete,
        "inline_image_sources": extract_inline_image_sources(html),
        "quote_evidence": decode_quote_evidence(html, text, state.full_body_fragment_bounds if state else ()),
    }
