"""Audit complete physical copies of incomplete blob prefixes."""

from collections import Counter, defaultdict
from hashlib import sha256

from hxdecode.blob import (
    decode_prefix_one_record_id, decode_repeated_blob_record_id, iter_blob_decodes,
)
from hxdecode.blob_body import decode_rich_blob_record_id
from hxdecode.blob_mail import decode_blob_header
from hxdecode.decompress import decode_store_record


def audit_incomplete_blob_copies(store):
    """Count exact prefix continuations without selecting or exporting bytes."""
    incomplete = defaultdict(list)
    for blob in iter_blob_decodes(store):
        if (blob.status != "decoded" and blob.prefix_record_id and blob.decoded_prefix
                and len(blob.decoded_prefix) < blob.declared_size):
            incomplete[blob.prefix_record_id, blob.declared_size].append(blob)

    variants = defaultdict(set)
    counts = Counter(eligible_prefixes=sum(map(len, incomplete.values())),
                     matching_copies=0, agreeing_prefixes=0, competing_prefixes=0,
                     prefixes_without_matching_copy=0)
    if not incomplete:
        return counts

    def compare(identity, payload):
        for blob in incomplete.get((identity, len(payload)), ()):
            if payload.startswith(blob.decoded_prefix):
                counts["matching_copies"] += 1
                variants[blob.offset].add(sha256(payload).digest())

    for record in store.iter_data_records():
        identity, payload, status = decode_store_record(store, record)
        if status in ("declared_length", "recovered_slot_tail"):
            compare(identity, payload)

    for blob in iter_blob_decodes(store):
        if blob.status != "decoded" or blob.payload is None:
            continue
        header = decode_blob_header(blob)
        identity = (header[0] if header else decode_rich_blob_record_id(blob)
                    or decode_prefix_one_record_id(blob.payload) or decode_repeated_blob_record_id(blob.payload))
        compare(identity, blob.payload)

    counts["agreeing_prefixes"] = sum(len(copies) == 1 for copies in variants.values())
    counts["competing_prefixes"] = sum(len(copies) > 1 for copies in variants.values())
    counts["prefixes_without_matching_copy"] = counts["eligible_prefixes"] - len(variants)
    return counts
