from types import SimpleNamespace

from hxdecode import blob_copy_audit as audit
from hxdecode.blob import BlobDecode


def test_copy_audit_distinguishes_identical_copies_and_competing_extensions(monkeypatch):
    blob = BlobDecode(512, 12, 4, "invalid_lz4", prefix_record_id=19, decoded_prefix=b"ab")
    copies = [(19, b"abcd", "declared_length"), (19, b"abcd", "recovered_slot_tail"),
              (19, b"abc", "declared_length"), (20, b"abce", "declared_length"),
              (19, b"abcf", "length_mismatch")]
    def records():
        return (SimpleNamespace(decoded=copy, slot_header=SimpleNamespace(file_offset=(index + 2) * 512, size_a=16))
                for index, copy in enumerate(copies))

    store = SimpleNamespace(iter_data_records=records)
    entries = [SimpleNamespace(key=1, size_word_a=52, size_word_b=19),
               SimpleNamespace(key=2, size_word_a=56, size_word_b=19)]
    monkeypatch.setattr(audit, "iter_index_nodes", lambda _: [SimpleNamespace(entries=entries)])
    monkeypatch.setattr(audit, "iter_blob_decodes", lambda _: iter([blob]))
    monkeypatch.setattr(audit, "decode_store_record", lambda _, record: record.decoded)

    counts = audit.audit_incomplete_blob_copies(store)
    assert counts["matching_copies"] == 2
    assert counts["agreeing_prefixes"] == 1
    assert counts["competing_prefixes"] == 0
    assert counts["indexed_sources"] == 1
    assert counts["indexed_matching_copies"] == 1

    copies.append((19, b"abce", "declared_length"))
    counts = audit.audit_incomplete_blob_copies(store)
    assert counts["matching_copies"] == 3
    assert counts["agreeing_prefixes"] == 0
    assert counts["competing_prefixes"] == 1
    assert counts["competing_prefixes_with_one_indexed_variant"] == 1

    entries.append(SimpleNamespace(key=7, size_word_a=56, size_word_b=19))
    counts = audit.audit_incomplete_blob_copies(store)
    assert counts["competing_prefixes_with_one_indexed_variant"] == 0
    assert counts["competing_prefixes_with_multiple_indexed_variants"] == 1

    monkeypatch.setattr(audit, "decode_prefix_one_metadata_ids",
                        lambda payload: (19, 23) if len(payload) == 4 else None)
    counts = audit.audit_incomplete_blob_copies(store)
    assert counts["competing_prefixes_with_new_agreeing_metadata"] == 1
    monkeypatch.setattr(audit, "decode_prefix_one_metadata_ids",
                        lambda payload: (19, 23) if payload == b"abcd" else None)
    counts = audit.audit_incomplete_blob_copies(store)
    assert counts["competing_prefixes_with_new_agreeing_metadata"] == 0
