"""Compare non-catalog category pair evidence across read-only snapshots."""

from collections import Counter

from hxdecode.blob import decode_prefix_one_record_id, decode_repeated_blob_record_id, iter_blob_decodes
from hxdecode.blob_body import decode_rich_blob_record_id
from hxdecode.blob_mail import decode_blob_header
from hxdecode.decompress import decode_store_record
from hxdecode.omc_categories import iter_hxstore_category_catalog_entries, iter_omc_category_id_pairs, read_omc_category_catalogs


def _identified_payloads(store):
    for slot in store.iter_data_records():
        identity, payload, status = decode_store_record(store, slot)
        if identity and status in ("declared_length", "recovered_slot_tail"):
            yield identity, payload
    for blob in iter_blob_decodes(store):
        if blob.status != "decoded" or blob.payload is None:
            continue
        header = decode_blob_header(blob)
        identity = (header[0] if header else decode_rich_blob_record_id(blob)
                    or decode_prefix_one_record_id(blob.payload) or decode_repeated_blob_record_id(blob.payload))
        if identity:
            yield identity, blob.payload


def _candidate_pairs(store, categories):
    observed = set()
    for identity, payload in _identified_payloads(store):
        pairs = set(iter_omc_category_id_pairs(payload, categories))
        if not pairs:
            continue
        catalog = {(entry.category_id, entry.entry_offset)
                   for entry in iter_hxstore_category_catalog_entries(payload)}
        observed.update((identity, category_id) for category_id, _ in pairs - catalog)
    return observed


def audit_category_pair_delta(before, after):
    """Count changed local record/category pairs while ignoring physical relocation."""
    categories = tuple(entry for store in (before, after)
                       for _, entry in read_omc_category_catalogs(store.path.parent))
    original, updated = (_candidate_pairs(store, categories) for store in (before, after))
    return Counter(
        catalog_ids_compared=len({entry.category_id for entry in categories}),
        before_pairs=len(original), after_pairs=len(updated), unchanged_pairs=len(original & updated),
        added_pairs=len(updated - original), removed_pairs=len(original - updated),
    )
