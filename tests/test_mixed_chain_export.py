import struct

from hxdecode import mixed_chain_export as export


def test_member_link_requires_a_typed_unambiguous_backlink(monkeypatch):
    def object_payload(record, kind, root, count, size):
        payload = bytearray(size)
        struct.pack_into("<IIHHI", payload, 8, count, size - 8, 6, 0x0570, record)
        struct.pack_into("<H", payload, 44, kind)
        struct.pack_into("<I", payload, 48, root)
        return payload

    parent = object_payload(17, 0x02A5, 42, 5, 320)
    for offset in (0, 20, 112, 140, 160, 188, 208, 236):
        struct.pack_into("<I", parent, 64 + offset, 57)
    member = object_payload(57, 0x02BD, 17, 3, 64)
    records = [("record_slot", 512, 17, parent), ("record_slot", 1024, 57, member)]
    upstream = object_payload(71, 0x02A8, 17, 2, 256)
    for offset in (0, 20, 112, 140):
        struct.pack_into("<I", upstream, 64 + offset, 78)
    child = object_payload(78, 0x02A9, 71, 1, 64)
    records.extend((("record_slot", 2048, 71, upstream), ("record_slot", 2560, 78, child)))
    monkeypatch.setattr(export, "_physical_payloads", lambda _: iter(records))

    reciprocal = {
        "source_kind": "record_slot", "source_offset": 2048, "parent_id": 71,
        "child_id": 78, "child_object_type": 0x02A9, "first_field_offset": 64,
    }
    assert list(export.iter_mixed_chain_member_links(None)) == [{
        "source_kind": "record_slot", "source_offset": 512, "parent_id": 17,
        "child_id": 57, "child_object_type": 0x02BD, "first_field_offset": 64,
    }, reciprocal]
    records.append(("record_slot", 1536, 57, object_payload(57, 0x02BD, 23, 3, 64)))
    assert list(export.iter_mixed_chain_member_links(None)) == [reciprocal]
    struct.pack_into("<I", upstream, 204, 0)
    assert list(export.iter_mixed_chain_member_links(None)) == []
