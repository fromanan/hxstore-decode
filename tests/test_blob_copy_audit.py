from types import SimpleNamespace

from hxdecode import blob_copy_audit as audit
from hxdecode.blob import BlobDecode


def test_copy_audit_distinguishes_identical_copies_and_competing_extensions(monkeypatch):
    blob = BlobDecode(512, 12, 4, "invalid_lz4", prefix_record_id=19, decoded_prefix=b"ab")
    copies = [(19, b"abcd", "declared_length"), (19, b"abcd", "recovered_slot_tail"),
              (19, b"abc", "declared_length"), (20, b"abce", "declared_length"),
              (19, b"abcf", "length_mismatch")]
    store = SimpleNamespace(iter_data_records=lambda: iter(copies))
    monkeypatch.setattr(audit, "iter_blob_decodes", lambda _: iter([blob]))
    monkeypatch.setattr(audit, "decode_store_record", lambda _, record: record)

    counts = audit.audit_incomplete_blob_copies(store)
    assert counts["matching_copies"] == 2
    assert counts["agreeing_prefixes"] == 1
    assert counts["competing_prefixes"] == 0

    copies.append((19, b"abce", "declared_length"))
    counts = audit.audit_incomplete_blob_copies(store)
    assert counts["matching_copies"] == 3
    assert counts["agreeing_prefixes"] == 0
    assert counts["competing_prefixes"] == 1
