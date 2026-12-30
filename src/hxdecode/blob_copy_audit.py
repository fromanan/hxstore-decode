"""Audit complete physical copies of incomplete blob prefixes."""

from collections import Counter, defaultdict
from hashlib import sha256

from hxdecode.blob import (
    decode_prefix_one_metadata_ids, decode_prefix_one_record_id, decode_repeated_blob_record_id, iter_blob_decodes,
)
from hxdecode.blob_body import decode_rich_blob_record_id
from hxdecode.blob_mail import decode_blob_header
from hxdecode.body import extract_unique_closed_html
from hxdecode.cola_index import iter_index_nodes
from hxdecode.constants import SLOT_SIZE
from hxdecode.decompress import decode_store_record
from hxdecode.index_links import INDEX_LENGTH_ADJUSTMENT


def audit_incomplete_blob_copies(store):
    """Count exact prefix continuations without selecting or exporting bytes."""
    incomplete = defaultdict(list)
    for blob in iter_blob_decodes(store):
        if (blob.status != "decoded" and blob.prefix_record_id and blob.decoded_prefix
                and len(blob.decoded_prefix) < blob.declared_size):
            incomplete[blob.prefix_record_id, blob.declared_size].append(blob)

    variants = defaultdict(set)
    indexed_variants = defaultdict(set)
    metadata_witnesses = defaultdict(set)
    body_witnesses = defaultdict(set)
    counts = Counter(eligible_prefixes=sum(map(len, incomplete.values())),
                     matching_copies=0, agreeing_prefixes=0, competing_prefixes=0,
                     prefixes_without_matching_copy=0, indexed_sources=0, indexed_matching_copies=0,
                     competing_prefixes_with_one_indexed_variant=0,
                     competing_prefixes_with_multiple_indexed_variants=0,
                     competing_prefixes_with_new_agreeing_metadata=0,
                     competing_prefixes_with_new_agreeing_html=0)
    if not incomplete:
        return counts

    eligible_ids = {identity for identity, _ in incomplete}
    entries = {
        (entry.key * SLOT_SIZE, entry.size_word_a, entry.size_word_b)
        for node in iter_index_nodes(store) for entry in node.entries if entry.size_word_b in eligible_ids
    }
    counts["indexed_sources"] = sum(
        (blob.offset, blob.compressed_size + INDEX_LENGTH_ADJUSTMENT, blob.prefix_record_id) in entries
        for group in incomplete.values() for blob in group
    )

    def compare(identity, payload, offset, compressed_size):
        for blob in incomplete.get((identity, len(payload)), ()):
            if payload.startswith(blob.decoded_prefix):
                counts["matching_copies"] += 1
                digest = sha256(payload).digest()
                if digest not in variants[blob.offset]:
                    metadata_witnesses[blob.offset].add(decode_prefix_one_metadata_ids(payload))
                    html = extract_unique_closed_html(payload)
                    body_witnesses[blob.offset].add(sha256(html.encode()).digest() if html else None)
                variants[blob.offset].add(digest)
                if (offset, compressed_size + INDEX_LENGTH_ADJUSTMENT, identity) in entries:
                    counts["indexed_matching_copies"] += 1
                    indexed_variants[blob.offset].add(digest)

    for record in store.iter_data_records():
        identity, payload, status = decode_store_record(store, record)
        if status in ("declared_length", "recovered_slot_tail"):
            compare(identity, payload, record.slot_header.file_offset, record.slot_header.size_a)

    for blob in iter_blob_decodes(store):
        if blob.status != "decoded" or blob.payload is None:
            continue
        header = decode_blob_header(blob)
        identity = (header[0] if header else decode_rich_blob_record_id(blob)
                    or decode_prefix_one_record_id(blob.payload) or decode_repeated_blob_record_id(blob.payload))
        compare(identity, blob.payload, blob.offset, blob.compressed_size)

    counts["agreeing_prefixes"] = sum(len(copies) == 1 for copies in variants.values())
    counts["competing_prefixes"] = sum(len(copies) > 1 for copies in variants.values())
    counts["competing_prefixes_with_one_indexed_variant"] = sum(
        len(copies) > 1 and len(indexed_variants.get(offset, ())) == 1 for offset, copies in variants.items()
    )
    counts["competing_prefixes_with_multiple_indexed_variants"] = sum(
        len(copies) > 1 and len(indexed_variants.get(offset, ())) > 1 for offset, copies in variants.items()
    )
    for group in incomplete.values():
        for blob in group:
            if len(variants.get(blob.offset, ())) <= 1:
                continue
            metadata = metadata_witnesses[blob.offset]
            bodies = body_witnesses[blob.offset]
            counts["competing_prefixes_with_new_agreeing_metadata"] += (
                len(metadata) == 1 and None not in metadata
                and decode_prefix_one_metadata_ids(blob.decoded_prefix) is None
            )
            counts["competing_prefixes_with_new_agreeing_html"] += (
                len(bodies) == 1 and None not in bodies and extract_unique_closed_html(blob.decoded_prefix) is None
            )
    counts["prefixes_without_matching_copy"] = counts["eligible_prefixes"] - len(variants)
    return counts
