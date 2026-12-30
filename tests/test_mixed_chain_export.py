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


def test_catalog_reference_requires_unique_target_and_agreeing_source(monkeypatch):
    reference = bytearray(64)
    struct.pack_into("<IIHHI", reference, 8, 1, 56, 6, 0x0570, 17)
    struct.pack_into("<I", reference, 36, 57)
    struct.pack_into("<H", reference, 44, 0x0049)
    struct.pack_into("<I", reference, 48, 42)
    catalog = bytearray(143)
    catalog[:4] = b"\x06\0\0\0"
    for offset in (39, 59, 67, 87, 107, 139):
        struct.pack_into("<I", catalog, offset, 57)
    monkeypatch.setattr(export, "decode_hxstore_category_catalog_reference", lambda _: 57)
    records = [("record_slot", 512, 17, reference), ("blob", 1024, 0, catalog)]
    monkeypatch.setattr(export, "_physical_payloads", lambda _: iter(records))

    assert list(export.iter_mixed_chain_member_links(None)) == []
    assert list(export.iter_mixed_chain_member_links(None, include_catalogs=True)) == [{
        "kind": "category_catalog_reference", "source_kind": "record_slot", "source_offset": 512,
        "record_id": 17, "account_root_id": 42, "catalog_record_id": 57, "catalog_source_offset": 1024,
    }]

    records.append(("blob", 1536, 0, catalog))
    assert list(export.iter_mixed_chain_member_links(None, include_catalogs=True)) == []
    records.pop()
    conflicting = bytearray(reference)
    struct.pack_into("<I", conflicting, 36, 58)
    records.append(("record_slot", 1536, 17, conflicting))
    assert list(export.iter_mixed_chain_member_links(None, include_catalogs=True)) == []


def test_category_pair_candidates_require_both_catalog_words(monkeypatch):
    from hxdecode.omc_categories import OmcCategory

    category = OmcCategory("1234567890123456", "Fixture", 1)
    ident = int(category.category_id, 16)
    payload = bytearray(80)
    payload[10:18] = ident.to_bytes(8, "little")
    payload[54:62] = ident.to_bytes(8, "big")
    monkeypatch.setattr(export, "_physical_payloads", lambda _: iter([("record_slot", 512, 0, payload)]))

    assert list(export.iter_mixed_chain_member_links(None)) == []
    assert list(export.iter_mixed_chain_member_links(None, categories=(category,))) == [{
        "kind": "category_pair_candidate", "source_kind": "record_slot", "source_offset": 512,
        "category_id": category.category_id, "pair_offset": 10,
        "in_catalog_entry": False, "has_mailbox_guid": False,
    }]
    payload[54] = 0
    assert list(export.iter_mixed_chain_member_links(None, categories=(category,))) == []


def test_category_folder_frames_require_unambiguous_typed_folder(monkeypatch):
    reference = bytearray(80)
    struct.pack_into("<IIIIIIII", reference, 8, 57, 0, 2, 42, 0, 57, 0, 42)
    folder = bytearray(64)
    struct.pack_into("<IIHHI", folder, 8, 1, 56, 6, 0x0570, 57)
    struct.pack_into("<H", folder, 44, 0x004D)
    struct.pack_into("<I", folder, 48, 42)
    monkeypatch.setattr(export, "_category_pairs", lambda kind, offset, *_:
                        iter([{"in_catalog_entry": False}]) if offset == 512 else iter(()))
    rows = [("record_slot", 512, 0, reference), ("record_slot", 1024, 57, folder)]
    monkeypatch.setattr(export, "_physical_payloads", lambda _: iter(rows))
    assert list(export.iter_mixed_chain_member_links(None, categories=(1,), include_category_folders=True))[-1] == {
        "kind": "category_candidate_folder_frame", "source_kind": "record_slot", "source_offset": 512,
        "frame_offset": 8, "account_root_id": 42, "local_folder_id": 57, "raw_tag": 2,
    }
    struct.pack_into("<I", folder, 48, 43)
    assert len(list(export.iter_mixed_chain_member_links(None, categories=(1,), include_category_folders=True))) == 1


def test_category_mailbox_audit_keeps_ambiguous_literal_separate_from_framed(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from hxdecode.omc_categories import OmcCategory

    guid = "12345678-1234-1234-1234-123456789012"
    category = OmcCategory("1234567890123456", "Fixture", 1)
    identity = int(category.category_id, 16)
    pair = identity.to_bytes(8, "little") + bytes(36) + identity.to_bytes(8, "big")
    payload = pair + guid.encode("utf-16-le")
    monkeypatch.setattr(export, "sync_mailbox_guid_owners", lambda _: {guid: {"a", "b"}})
    monkeypatch.setattr(export, "read_omc_category_catalogs", lambda _: [(None, category)])
    monkeypatch.setattr(export, "_physical_payloads", lambda _: iter([("blob", 512, 17, payload)]))
    counts = export.audit_category_mailbox_context(SimpleNamespace(path=tmp_path / "HxStore.hxd"))
    assert counts["ambiguous_initialize_guids"] == 1
    assert counts["unique_initialize_guids"] == 0
    assert counts["category_pair_sources"] == counts["ambiguous_literal_sources"] == 1
    assert counts["ambiguous_framed_sources"] == 0
