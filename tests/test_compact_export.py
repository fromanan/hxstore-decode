from datetime import datetime, timezone
from struct import pack_into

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

    entry["timestamp_utc"] = display.replace(day=2).isoformat()
    assert list(compact_export._decode_compact_copy(None, entry, {}, {}, True)) == []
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


def test_compact_member_accepts_agreeing_variants_only(monkeypatch):
    from collections import defaultdict

    entry = {"header_record_ref": 17, "body_record_ref": 42}
    slots = defaultdict(set, {17: {512, 1024}, 42: {2048}})
    blobs = defaultdict(set)
    copies = {
        17: [("record_slot", 512, b"header one"), ("record_slot", 1024, b"header two")],
        42: [("record_slot", 2048, b"body one")],
    }
    monkeypatch.setattr(compact_export, "_read_complete_copies",
                        lambda store, identity, slots, blobs: iter(copies[identity]))

    def verified(entry, header, body, include_member_bodies):
        yield {"kind": "compact_member_body", "primary_message_id": "<fixture@example.test>",
               "formatted_html": b"same HTML"}

    monkeypatch.setattr(compact_export, "_decode_compact_pair", verified)
    assert len(list(compact_export._decode_compact_copy(None, entry, slots, blobs, True))) == 1

    def conflicting(entry, header, body, include_member_bodies):
        yield {"kind": "compact_member_body", "primary_message_id": "<fixture@example.test>",
               "formatted_html": header[2]}

    monkeypatch.setattr(compact_export, "_decode_compact_pair", conflicting)
    assert list(compact_export._decode_compact_copy(None, entry, slots, blobs, True)) == []
    slots[17].add(1536)
    monkeypatch.setattr(compact_export, "_decode_compact_pair", verified)
    assert list(compact_export._decode_compact_copy(None, entry, slots, blobs, True)) == []
