"""Serialize corroborated body candidates for an archive consumer."""

from datetime import datetime
from html import unescape

from hxdecode.blob import iter_blob_decodes
from hxdecode.blob_body import BlobBodyIndex
from hxdecode.body import extract_inline_image_sources, has_closed_html, html_to_text
from hxdecode.quoted_export import decode_quote_evidence


def build_body_index(store):
    index = BlobBodyIndex()
    for blob in iter_blob_decodes(store):
        index.add(blob)
        index.add_external_references(blob, store.path.parent)
    return index


def recover_body_evidence(index, profile, row, message_ids, *, observation=None, state=None, local_times=None):
    """Return the first independently corroborated body for a preview record."""
    if row["body_closed_html"] and row["body_source"] not in (None, "preview"):
        return None
    display = datetime.fromisoformat(row["display_time"]) if row["display_time"] else None
    preview = row["body_text"]
    mid = row["internet_message_id"]
    ids = frozenset(message_ids)
    body = index.resolve(mid, display) if mid and display else None
    source = "blob_body"
    if body is None and preview and display:
        body = index.resolve_preview(ids, display, preview, mid)
        source = "preview_matched_blob"
    if body is None and preview and display:
        body = index.resolve_external_preview(profile, ids, display, preview, mid)
        source = "external_blob_body"
    metadata = observation.metadata if observation else None
    observed_times = (metadata.sent_at, (state.received_at if state and state.received_at else metadata.received_at)) if metadata else (None, None)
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
        "body_source_file": body.source_file,
        "body_text": text, "body_html": html, "body_closed_html": complete,
        "inline_image_sources": extract_inline_image_sources(html),
        "quote_evidence": decode_quote_evidence(html, text, state.full_body_fragment_bounds if state else ()),
    }
