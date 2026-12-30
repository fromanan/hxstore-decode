from collections import defaultdict
from datetime import datetime, timezone
from struct import pack_into
from types import SimpleNamespace

from hxdecode import compact_export


def test_repeated_compact_body_requires_identity_and_matching_display_clock(monkeypatch):
    header = bytearray(360)
    pack_into("<IIHHI", header, 8, 1, len(header) - 8, 6, 0x0570, 17)
    pack_into("<H", header, 44, 0x00BF)
    pack_into("<I", header, 48, 42)
    for offset in (334, 354):
        pack_into("<I", header, offset, 57)
    body = b"<html><body>Fixture body</body></html>"
    records = {
        17: ("record_slot", 512, bytes(header)),
        57: ("record_slot", 1024, body),
    }
    display = datetime(2026, 1, 1, tzinfo=timezone.utc)
    monkeypatch.setattr(compact_export, "_read_unique_copy", lambda store, identity, slots, blobs: records.get(identity))
    monkeypatch.setattr(compact_export, "extract_dotnet_timestamp", lambda _: display)
    monkeypatch.setattr(compact_export, "decode_local_mail_message_id", lambda *_, **__: "<fixture@example.test>")
    entry = {
        "source_offset": 4096, "entry_offset": 0, "header_record_ref": 17,
        "body_record_ref": 57, "timestamp_utc": display.isoformat(),
    }
    assert list(compact_export._decode_compact_copy(None, entry, {57: {1024}}, {}, False)) == []
    witness, = compact_export._decode_compact_copy(None, entry, {}, {}, True)
    assert witness["kind"] == "compact_member_body"
    assert witness["body_source_kind"] == "record_slot"
    assert witness["body_offset"] == 1024

    entry_clock = display.replace(day=2)
    entry["timestamp_utc"] = entry_clock.isoformat()
    assert list(compact_export._decode_compact_copy(None, entry, {}, {}, True)) == []
    monkeypatch.setattr(compact_export, "message_id_candidates",
                        lambda _: {"<fixture@example.test>", "<other@example.test>"})
    exact_sync = {("<fixture@example.test>", entry_clock)}
    witness, = compact_export._decode_compact_copy(None, entry, {}, {}, True, exact_sync)
    assert witness["identity_evidence"] == "physical_id_sync_display"
    assert list(compact_export._decode_compact_pair(
        entry, records[17], records[57], True, exact_sync, unique_physical_pair=True, bounded_body_slot=True,
    )) == []
    bounded_entry = dict(entry, timestamp_utc=display.isoformat())
    bounded, = compact_export._decode_compact_pair(
        bounded_entry, records[17], records[57], True, {("<fixture@example.test>", display)},
        unique_physical_pair=True, bounded_body_slot=True,
    )
    assert bounded["identity_evidence"] == "bounded_slot_sync_display"
    assert list(compact_export._decode_compact_pair(
        bounded_entry, records[17], records[57], True, set(), unique_physical_pair=True, bounded_body_slot=True,
    )) == []
    monkeypatch.setattr(compact_export, "extract_dotnet_timestamp", lambda _: None)
    witness, = compact_export._decode_compact_copy(None, entry, {}, {}, True, exact_sync)
    assert witness["identity_evidence"] == "physical_id_sync_display"
    monkeypatch.setattr(compact_export, "extract_dotnet_timestamp", lambda _: display)
    assert list(compact_export._decode_compact_pair(
        entry, records[17], records[57], True, exact_sync,
    )) == []
    assert list(compact_export._decode_compact_copy(
        None, entry, {}, {}, True, exact_sync | {("<other@example.test>", entry_clock)},
    )) == []
    entry["timestamp_utc"] = display.isoformat()
    pack_into("<I", header, 354, 59)
    records[17] = ("record_slot", 512, bytes(header))
    assert list(compact_export._decode_compact_copy(None, entry, {}, {}, True)) == []

    pack_into("<I", header, 354, 57)
    records[17] = ("record_slot", 512, bytes(header))
    prefix = bytearray(112)
    prefix[:4] = b"\x02\0\0\0"
    for offset in (39, 59, 67, 87, 107):
        pack_into("<I", prefix, offset, 57)
    records[57] = ("blob", 1024, bytes(prefix) + "IPM.Note\0".encode("utf-16-le") + body)
    witness, = compact_export._decode_compact_copy(None, entry, {}, {}, True)
    assert witness["body_source_kind"] == "blob"
    pack_into("<I", prefix, 67, 56)
    records[57] = ("blob", 1024, bytes(prefix) + "IPM.Note\0".encode("utf-16-le") + body)
    assert list(compact_export._decode_compact_copy(None, entry, {}, {}, True)) == []

    records[57] = ("record_slot", 1024, body)
    monkeypatch.setattr(compact_export, "decode_local_mail_message_id", lambda *_, **__: None)
    monkeypatch.setattr(compact_export, "message_id_candidates",
                        lambda _: {"<fixture@example.test>", "<other@example.test>"})
    assert list(compact_export._decode_compact_copy(None, entry, {}, {}, True)) == []
    correct = {("<fixture@example.test>", display)}
    witness, = compact_export._decode_compact_copy(None, entry, {}, {}, True, correct)
    assert witness["primary_message_id"] == "<fixture@example.test>"
    assert witness["identity_evidence"] == "shared_id_sync_display"
    correct.add(("<other@example.test>", display))
    assert list(compact_export._decode_compact_copy(None, entry, {}, {}, True, correct)) == []


def test_compact_member_accepts_agreeing_variants_only(monkeypatch):
    entry = {"header_record_ref": 17, "body_record_ref": 42}
    slots = defaultdict(set, {17: {512, 1024}, 42: {2048}})
    blobs = defaultdict(set)
    copies = {
        17: [("record_slot", 512, b"header one"), ("record_slot", 1024, b"header two")],
        42: [("record_slot", 2048, b"body one")],
    }
    monkeypatch.setattr(compact_export, "_read_complete_copies",
                        lambda store, identity, slots, blobs: iter(copies[identity]))

    def verified(entry, header, body, include_member_bodies, sync_identities):
        yield {"kind": "compact_member_body", "primary_message_id": "<fixture@example.test>",
               "formatted_html": b"same HTML",
               "identity_evidence": "physical_primary" if header[1] == 1024 else "shared_id_sync_display"}

    monkeypatch.setattr(compact_export, "_decode_compact_pair", verified)
    witnesses = list(compact_export._decode_compact_copy(None, entry, slots, blobs, True))
    assert len(witnesses) == 1
    assert witnesses[0]["identity_evidence"] == "physical_primary"

    def conflicting(entry, header, body, include_member_bodies, sync_identities):
        yield {"kind": "compact_member_body", "primary_message_id": "<fixture@example.test>",
               "formatted_html": header[2]}

    monkeypatch.setattr(compact_export, "_decode_compact_pair", conflicting)
    assert list(compact_export._decode_compact_copy(None, entry, slots, blobs, True)) == []
    slots[17].add(1536)
    monkeypatch.setattr(compact_export, "_decode_compact_pair", verified)
    assert list(compact_export._decode_compact_copy(None, entry, slots, blobs, True)) == []



def test_bounded_slot_requires_known_tail_failure_and_no_other_physical_copy(monkeypatch):
    payload = b"<html>Fixture</html>"
    slot = SimpleNamespace(raw_data=b"\0" * 8 + (0x02B0).to_bytes(4, "little"),
                           slot_header=SimpleNamespace(size_b=len(payload) + 8 + 17))
    store = SimpleNamespace(read_record=lambda *_: slot)
    slots = {42: {512}}
    blobs = {42: set()}
    monkeypatch.setattr(compact_export, "decode_store_record", lambda *_: (42, payload, "length_mismatch"))
    monkeypatch.setattr(compact_export, "slot_decode_failure", lambda *_: ("truncated_offset", 1))
    assert compact_export._read_bounded_body_slot(store, 42, slots, blobs) == ("record_slot", 512, payload)
    assert compact_export._read_bounded_body_slot(store, 42, slots, {42: {(1024, 200)}}) is None
    slot.slot_header.size_b += 1
    assert compact_export._read_bounded_body_slot(store, 42, slots, blobs) is None
    slot.slot_header.size_b -= 1
    monkeypatch.setattr(compact_export, "slot_decode_failure", lambda *_: ("bad_offset", 1))
    assert compact_export._read_bounded_body_slot(store, 42, slots, blobs) is None


def test_indexed_blob_requires_unique_blob_and_unindexed_failed_slot(monkeypatch):
    slot = object()
    store = SimpleNamespace(read_record=lambda *_: slot)
    slots = {42: {512}}
    blobs = {42: {(1024, 100)}}
    blob_index = {(42, "blob", 1024)}
    monkeypatch.setattr(compact_export, "decode_store_record", lambda *_: (42, b"prefix", "length_mismatch"))
    monkeypatch.setattr(compact_export, "slot_decode_failure", lambda *_: ("bad_offset", 1))
    monkeypatch.setattr(compact_export, "read_indexed_blob_payload", lambda *_: b"HTML")
    assert compact_export._read_indexed_body_over_bad_slot(store, 42, slots, blobs, blob_index) == (
        "blob", 1024, b"HTML",
    )
    assert compact_export._read_indexed_body_over_bad_slot(store, 42, slots, blobs, set()) is None
    assert compact_export._read_indexed_body_over_bad_slot(
        store, 42, slots, blobs, blob_index | {(42, "record_slot", 512)},
    ) is None
    monkeypatch.setattr(compact_export, "extract_unique_closed_html", lambda body: body)
    assert compact_export._read_indexed_body_over_bad_slot(store, 42, slots, blobs, blob_index) is None
    monkeypatch.setattr(compact_export, "extract_unique_closed_html", lambda _: None)
    monkeypatch.setattr(compact_export, "decode_store_record", lambda *_: (42, b"body", "declared_length"))
    assert compact_export._read_indexed_body_over_bad_slot(store, 42, slots, blobs, blob_index) is None
