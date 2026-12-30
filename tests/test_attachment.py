import struct
from types import SimpleNamespace

import pytest

from hxdecode import attachment


def test_attachment_references_keep_provenance_and_reject_external_paths(tmp_path, monkeypatch):
    directory = tmp_path / "Files/S0/7/Attachments"
    directory.mkdir(parents=True)
    fixture = directory / "one.txt"
    fixture.write_bytes(b"fixture")
    outside = tmp_path / "outside.txt"
    outside.touch()
    (directory / "link.txt").symlink_to(outside)
    prefix = "~/Files/S0/7/Attachments/"
    values = [
        "IPM.Note", "Example attachment", prefix + "one.txt", prefix + "one.txt",
        "Missing attachment", prefix + "missing.txt", prefix + "link.txt",
        prefix + "../../../../../outside.txt",
    ]
    data = "\0".join(values).encode("utf-16le")
    record = SimpleNamespace(
        raw_data=bytes(8) + struct.pack("<I", 0x10013),
        slot_header=SimpleNamespace(file_offset=4096),
    )
    monkeypatch.setattr(attachment, "decode_store_record", lambda *_: (21, data, "declared_length"))
    store = SimpleNamespace(path=tmp_path / "HxStore.hxd", iter_data_records=lambda: iter([record]))
    refs = list(attachment.iter_attachment_references(store))
    assert [ref.disk_path.name for ref in refs] == ["one.txt", "missing.txt"]
    assert [ref.size for ref in refs] == [7, None]
    assert all(ref.record_id == 21 and ref.record_offset == 4096 and ref.in_mail_record for ref in refs)


def test_links_only_paths_corroborated_by_one_message_header(tmp_path, monkeypatch):
    prefix = "~/Files/S0/7/Attachments/"

    def reference(record_id, offset, name, *, header=False, mail=False):
        return attachment.AttachmentReference(
            record_id, offset, name, tmp_path / name, None, "",
            mail or header, prefix + name, header,
        )

    verified = reference(21, 4096, "verified.txt", header=True)
    ambiguous_a = reference(22, 4608, "ambiguous.txt", header=True)
    ambiguous_b = reference(22, 5120, "ambiguous.txt", header=True)
    rich_only = reference(23, 5632, "rich.txt", mail=True)
    sources = [
        reference(24, 6144, "verified.txt"),
        reference(24, 6144, "ambiguous.txt"),
        reference(24, 6144, "rich.txt"),
        reference(24, 6144, "unseen.txt"),
    ]
    monkeypatch.setattr(attachment, "iter_attachment_references", lambda _: iter([
        verified, ambiguous_a, ambiguous_b, rich_only, *sources,
    ]))
    assert list(attachment.iter_attachment_message_links(None)) == [
        attachment.AttachmentMessageLink(sources[0], verified),
    ]


def test_validated_message_header_can_corroborate_attachment(tmp_path, monkeypatch):
    ref = "~/Files/S0/7/Attachments/verified.txt"
    mixed = bytearray(64)
    struct.pack_into("<IIHHI", mixed, 8, 1, 100, 6, 0x0570, 21)
    struct.pack_into("<HI", mixed, 44, 0xBF, 0)
    data = bytes(mixed) + ("IPM.Note\0Fixture\0" + ref).encode("utf-16le")
    header = SimpleNamespace(
        raw_data=bytes(8) + struct.pack("<I", 0x10013),
        slot_header=SimpleNamespace(file_offset=4096),
        decoded=(21, data, "declared_length"),
    )
    other = SimpleNamespace(
        raw_data=bytes(8) + struct.pack("<I", 0x105F0),
        slot_header=SimpleNamespace(file_offset=4608),
        decoded=(22, ref.encode("utf-16le"), "declared_length"),
    )
    monkeypatch.setattr(attachment, "decode_store_record", lambda _, r: r.decoded)
    store = SimpleNamespace(path=tmp_path / "HxStore.hxd", iter_data_records=lambda: iter([header, other]))
    [link] = attachment.iter_attachment_message_links(store)
    assert (link.source.record_offset, link.message.record_offset, link.method) == (
        4608, 4096, "unique_message_header_path",
    )


def test_blob_attachment_requires_validated_mail_header(tmp_path):
    from hxdecode.blob import BlobDecode

    ref = "~/Files/S0/7/Attachments/0/fixture.xlsx"
    local = tmp_path / ref[2:]
    local.parent.mkdir(parents=True)
    local.write_bytes(b"fixture")
    mixed = bytearray(64)
    struct.pack_into("<IIHHI", mixed, 8, 1, 100, 6, 0x0570, 21)
    struct.pack_into("<H", mixed, 44, 0xBF)
    payload = bytes(mixed) + ("IPM.Note\0fixture.xlsx\0" + ref).encode("utf-16le")

    [item] = attachment.iter_blob_attachment_references(
        tmp_path, BlobDecode(4096, 100, len(payload), "decoded", payload)
    )
    assert (item.record_id, item.record_offset, item.size) == (21, 4096, 7)
    assert item.disk_path == local and item.in_mail_record and item.is_message_header
    assert not list(attachment.iter_blob_attachment_references(
        tmp_path, BlobDecode(4096, 100, len(payload), "partial", payload)
    ))


def test_local_attachment_inventory_excludes_symlinks_and_other_file_kinds(tmp_path):
    directory = tmp_path / "Files/S0/7/Attachments"
    (directory / "0").mkdir(parents=True)
    (directory / "0/fixture.txt").write_bytes(b"fixture")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "external.txt").touch()
    (directory / "external").symlink_to(outside, target_is_directory=True)
    (directory / "linked.txt").symlink_to(outside / "external.txt")
    (directory.parent / "other.txt").touch()
    info = (directory / "0/fixture.txt").stat()
    assert list(attachment.iter_local_attachment_files(tmp_path)) == [
        attachment.LocalAttachmentFile(
            "Files/S0/7/Attachments/0/fixture.txt", 7,
            info.st_mtime, getattr(info, "st_birthtime", None),
            info.st_ino, info.st_mtime_ns, info.st_ctime_ns,
        )
    ]


def test_opaque_blob_inventory_does_not_assign_message_ownership(tmp_path):
    from hxdecode.blob import BlobDecode

    ref = "~/Files/S0/7/Attachments/0/fixture.xlsx"
    payload = ("IPM.Note\0fixture.xlsx\0" + ref).encode("utf-16le")
    [item] = attachment.iter_blob_attachment_references(
        tmp_path, BlobDecode(4096, 100, len(payload), "decoded", payload)
    )
    assert (item.record_id, item.record_offset) == (0, 4096)
    assert not item.in_mail_record and not item.is_message_header


def test_blob_attachment_reference_keeps_validated_section_offset(tmp_path):
    from hxdecode.blob import BlobDecode

    reference = "~/Files/S0/7/Attachments/0/fixture.xlsx"
    mixed = bytearray(64)
    struct.pack_into("<IIHHI", mixed, 8, 1, 100, 6, 0x0570, 21)
    struct.pack_into("<H", mixed, 44, 0xBF)
    strings = ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet\0IPM.Note\0fixture.xlsx\0" + reference).encode("utf-16le")
    payload = strings.ljust(556, b"\0") + struct.pack("<Q", 12345)
    header = struct.pack("<IHHIHH", len(payload), 5, 0x031E, len(payload), 0, 0x016A)
    data = bytes(mixed) + bytes.fromhex("00010000000001") + header + payload
    [reference] = attachment.iter_blob_attachment_references(
        tmp_path, BlobDecode(4096, 100, len(data), "decoded", data)
    )
    assert reference.section_offset == 71
    assert reference.section_filename == "fixture.xlsx"
    assert reference.section_size == 12345
    assert reference.section_media_type == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def test_inline_attachment_sequence_requires_explicit_cid_and_binary_separator():
    from hxdecode.attachment import iter_inline_attachment_references

    cid = "inline@fixture.test"
    filename = "fixture.png"
    path = "~/Files/S0/1/Attachments/0/fixture.png"
    separator = bytes.fromhex("00000e320e510e020e250e2107330e7e0e700e250101010100")
    material = cid.encode("utf-16-le") + separator + (filename + "\0" + path).encode("utf-16-le")
    assert list(iter_inline_attachment_references(material, {cid})) == [(cid, filename, path)]
    assert list(iter_inline_attachment_references(material, {"class@fixture.test"})) == []
    assert list(iter_inline_attachment_references(
        material.replace(separator, bytes(len(separator))), {cid},
    )) == []


def test_inline_attachment_accepts_verified_extended_separator_only():
    from hxdecode.attachment import iter_inline_attachment_references

    cid, name, path = "part@fixture.test", "fixture.png", "~/Files/S0/2/Attachments/0/fixture.png"
    prefix = bytes.fromhex("00000e320e510e020e250e210d030d030d")
    suffix = bytes.fromhex("07330e7e0e700e250101010100")
    before = cid.encode("utf-16-le") + prefix
    after = suffix + (name + "\0" + path).encode("utf-16-le")
    assert list(iter_inline_attachment_references(before + b"\x1a" + after, {cid})) == [(cid, name, path)]
    assert list(iter_inline_attachment_references(before + b"\x00" + after, {cid})) == []


def test_inline_attachment_long_sequence_validates_length_and_signature():
    from hxdecode.attachment import iter_inline_attachment_references

    cid, name, path = "part@fixture.test", "fixture.png", "~/Files/S0/2/Attachments/0/fixture.png"
    before = cid.encode("utf-16-le")
    after = (name + "\0" + path).encode("utf-16-le")
    separator = bytes(26) + b"\x0d\x20" + bytes(38)
    suffix = bytes.fromhex("01010101fff78212fff38212ffef8212ffeb821200")
    for extension in (b"", bytes.fromhex("07330e7e0e700e25")):
        material = before + separator + extension + suffix + after
        assert list(iter_inline_attachment_references(material, {cid})) == [(cid, name, path)]
        assert list(iter_inline_attachment_references(
            before + separator + extension + suffix[:-1] + b"\x01" + after, {cid},
        )) == []


@pytest.mark.parametrize("separator_hex", [
    "00000e7c0e9f0e990e480e7c0e7c0e360e910e320e250e700e020e990e9f0e8a0e21"
    "074407330e7e0e700e2501010101fff8821200",
    "00000e0a0e910e250e320e0a0e7c0e700e250e210e700e210e8a0e320e0a0e020e990e990e020e0a0e2c"
    "0e510e210e700e9907330e7e0e700e2501010101fffc8212fff8821200",
    "00000e0a0e910e250e320e0a0e7c0e700e1a0e7c0e0a0e9f0e510e210e700e990e020e990e990e020e0a0e2c"
    "0e510e210e700e9907330e7e0e700e2501010101fffc8212fff8821200",
], ids=["53-byte", "71-byte", "73-byte"])
def test_inline_attachment_accepts_alternate_fixed_layouts(separator_hex):
    cid, name, path = "part@fixture.test", "fixture.png", "~/Files/S0/2/Attachments/0/fixture.png"
    prefix = cid.encode("utf-16-le")
    separator = bytes.fromhex(separator_hex)
    suffix = (name + "\0" + path).encode("utf-16-le")
    references = attachment.iter_inline_attachment_references
    assert list(references(prefix + separator + suffix, {cid})) == [(cid, name, path)]
    assert list(references(prefix + separator + suffix, {"other@fixture.test"})) == []
    assert list(references(prefix + b"\x01" + separator[1:] + suffix, {cid})) == []


@pytest.mark.parametrize("separator_hex", [
    "00000e7c0e9f0e990e480e7c0e7c0e3602030e040e050e060e070e0802030405"
    "01010101fff8821200",
    "00000e010e020e030e040e050e7c0e060e070ea602030e040e050e0607080e090a0b"
    "0e010203040506070809fff8821200",
    "00000e320e510e030e030e0303030d030d030d030d0303030d0303030e0303030d200303"
    "0d2003030d0303030d0303030d260d1c03030d0303030d0303030d0303030e0303030e03"
    "0303030303030303ff038212ff038212ff038212ff03821200",
    "00000e320e510e020e250e210d030d030d1e07330e350e7e0e250101010100",
    "00000e320e510e020e250e210e090d2a0d030d240d1c0e0a0d240e020e1a0d260d200e230d20"
    "0d220d260d1e0d280d200d260d1c0e020d2a0d200d200d2a0e090e0a0d280e230e0a0d240e09"
    "01010101fff28212ffee8212ffea8212ffe6821200",
    "0000abababababab0dababababababababababababababababab0d20abababab0dab0e09abababab0dababab0dababab0dab"
    "abababababab0dababababab0dababab07330e350e7e0e2501010101fff78212fff38212ffef8212ffeb821200",
    "00000e0a0e910e250e320e0a0e7c0e700e990e020e910e360e320e990e210e510e0a0e2c0e21"
    "0e0a0e360e210e1a07330e7e0e700e2501010101fffc8212fff8821200",
    "00000e0a0e910e250e320e0a0e7c0e700e990e020e910e360e320e990e210e510e9f0e700e0a"
    "0e2c0e210e0a0e360e210e1a07330e7e0e700e2501010101fffc8212fff8821200",
    "00000e020e990e990e020e0a0e2c0e210e1a0e320e510e020e250e210101010100",
    "00000e7c0e9f0e990e480e7c0e7c0e360d1a0e480e480d1c0ea20e700e020e1a07330e7e0e700e"
    "2501010101fff8821200",
    "00000e320e510e250e090e020d240d280d1a0d220d280d260d260d1e0e090e210d200d240d200e"
    "0a0d2a0e1a0d200e1a0d260d1c0d030d030e090e0a0d1a0d1a0e230e090e210d1c01010101fffc"
    "8212fff48212fff08212ffec8212ffe8821200",
], ids=[
    "41-byte", "49-byte", "97-byte", "31-byte-alternate", "97-byte-alternate", "95-byte-variable",
    "67-byte", "71-byte", "33-byte", "49-byte-alternate", "97-byte-five-markers",
])
def test_variable_inline_layout_requires_opt_in(separator_hex):
    cid, name, path = "part@fixture.test", "fixture.png", "~/Files/S0/2/Attachments/0/fixture.png"
    prefix = cid.encode("utf-16-le")
    separator = bytes.fromhex(separator_hex)
    suffix = (name + "\0" + path).encode("utf-16-le")
    references = attachment.iter_inline_attachment_references
    assert list(references(prefix + separator + suffix, {cid})) == []
    assert list(references(prefix + separator + suffix, {cid}, variable_only=True)) == [(cid, name, path)]
    assert list(references(prefix + b"\x01" + separator[1:] + suffix, {cid}, variable_only=True)) == []


def test_inline_image_descriptor_uses_exact_positions_and_requires_ownership():
    cid, name, path = "inline@fixture.test", "picture.png", "~/Files/S0/1/Attachments/0/picture.png"
    prefix = cid.encode("utf-16-le") + bytes.fromhex("00000000000000010000000001")
    media = "image/png".encode("utf-16-le")
    descriptor = bytearray(94)
    descriptor[:8] = bytes.fromhex("0000000068010000")
    signature = bytes.fromhex("1d840311aa6611cd9bc800aa002fc45a0d00aa19290c0290784eb626be2172e1afc70002")
    descriptor[31:31 + len(signature)] = signature
    end = (name + "\0" + path).encode("utf-16-le")
    payload = prefix + bytes(906) + media + descriptor + end
    extract = attachment.iter_inline_attachment_references
    assert list(extract(payload, {cid}, variable_only=True)) == [(cid, name, path)]
    assert list(extract(payload, {cid})) == []
    shifted = prefix + bytes(907) + media + descriptor + end
    assert list(extract(shifted, {cid}, variable_only=True)) == []


def test_attachment_section_id_requires_both_exact_72_byte_fields():
    identifier = bytes(range(72))
    section = bytearray(1082)
    section[786:858] = identifier
    section[1010:1082] = identifier
    assert attachment.decode_attachment_section_id(section) == identifier.hex()
    assert attachment.decode_attachment_section_id(section[:-1]) is None
    section[1010] ^= 1
    assert attachment.decode_attachment_section_id(section) is None
    assert attachment.decode_attachment_section_id(bytes(1082)) is None


@pytest.mark.parametrize("lead,repeat,following,tail,layout", [
    (619, 224, 384, b"\0\0R\0", "repeated_descriptor"),
    (637, 224, 392, b"\0\0R\0", "repeated_descriptor"),
    (689, 224, 422, b"\0\0T\0", "repeated_descriptor"),
    (667, 224, 408, b"\0\0R\0", "repeated_descriptor"),
    (687, 224, 416, b"\0\0R\0", "repeated_descriptor"),
    (467, 114, 390, b"\0\0K\0", "compact_descriptor"),
    (467, 114, 738, b"\0\0C\0", "compact_descriptor"),
    (467, 114, 2040, b"\0\0K\0", "extended_compact_descriptor"),
    (467, 114, 2576, b"\0\0C\0", "extended_compact_descriptor"),
])
def test_rich_body_attachment_requires_three_exact_id_copies(lead, repeat, following, tail, layout):
    identifier = bytes(range(1, 73))
    path = "Files/S0/7/Attachments/0/fixture.png"
    encoded_path = ("~/" + path).encode("utf-16-le") + tail
    start = 800
    buffer = bytearray(start + following + 72)
    buffer[start:start + len(encoded_path)] = encoded_path
    for offset in (start - lead, start - lead + repeat, start + following):
        buffer[offset:offset + 72] = identifier
    if layout == "extended_compact_descriptor":
        buffer[start + following - 4] = 72
    assert attachment.corroborate_rich_body_attachment_id(buffer, path, identifier) == layout
    buffer[start + following] ^= 1
    assert attachment.corroborate_rich_body_attachment_id(buffer, path, identifier) is None


@pytest.mark.parametrize("lead,second,marker", [(333, 221, b"R"), (335, 221, b"K"), (449, 337, b"C")])
def test_corroborate_short_attachment_id(lead, second, marker):
    path = "Files/test.dat"
    identifier = bytes(range(1, 73))
    start = 500
    payload = bytearray(1000)
    encoded = ("~/" + path).encode("utf-16-le")
    payload[start:start + len(encoded) + 4] = encoded + b"\0\0" + marker + b"\0"
    payload[start - lead:start - lead + len(identifier)] = identifier
    payload[start - second:start - second + len(identifier)] = identifier
    assert attachment.corroborate_short_attachment_id(payload, path, identifier)
    payload[start - second] ^= 1
    assert not attachment.corroborate_short_attachment_id(payload, path, identifier)


def test_length_prefixed_attachment_requires_length_and_three_copies():
    identifier = bytes(range(1, 73))
    path = "Files/S0/7/Attachments/0/fixture.png"
    start = 800
    encoded = ("~/" + path).encode("utf-16-le") + b"\0\0S\0"
    payload = bytearray(1600)
    payload[start:start + len(encoded)] = encoded
    for position in (start - 449, start - 337, start + 662):
        payload[position:position + 72] = identifier
    payload[start + 658] = 72
    assert attachment.corroborate_rich_body_attachment_id(payload, path, identifier) == "length_prefixed_descriptor"
    payload[start + 658] = 71
    assert attachment.corroborate_rich_body_attachment_id(payload, path, identifier) is None


@pytest.mark.parametrize("separator_hex", [
    "00000e0a0e910e250e320e0a0e7c0e700e990e020e910e360e320e990e210e510e0a0e2c0e210e"
    "0a0e360e210e1a07330e7e0e700e2501010101fffc8212fff8821200",
    "00000e0a0e910e250e320e0a0e7c0e700e250e210e700e210e8a0e320e0a0e020e990e990e020e"
    "0a0e2c0e510e210e700e9907330e7e0e700e2501010101fffc8212fff8821200",
    "00000d280e020e090d2a0d200e210d1c0e0a0d260d220e230d280d200d1e0e0a0d240d2a0d200e"
    "230e1a0d030e1a0d2a0e090e210d1e0d220d240d1e0d1a0e0a0e0a07330e7e0e700e2501010101"
    "fff78212fff38212ffef8212ffeb821200",
])
def test_inline_layout_with_path_before_content_id_requires_opt_in(separator_hex):
    cid, name, path = "part@fixture.test", "fixture.png", "~/Files/S0/2/Attachments/0/fixture.png"
    prefix = (name + "\0" + path).encode("utf-16-le")
    separator = bytes.fromhex(separator_hex)
    suffix = (cid + ".png").encode("utf-16-le")
    references = attachment.iter_inline_attachment_references
    assert list(references(prefix + separator + suffix, {cid})) == []
    assert list(references(prefix + separator + suffix, {cid}, variable_only=True)) == [(cid, name, path)]
    assert list(references(prefix + separator + suffix, {"other@fixture.test"}, variable_only=True)) == []
    assert list(references(prefix + separator + suffix + b"z\x00", {cid}, variable_only=True)) == []
    assert list(references(prefix + separator[:-1] + b"\x01" + suffix, {cid}, variable_only=True)) == []


def test_016a_attachment_path_requires_two_complete_matching_groups():
    import struct

    from hxdecode.attachment import corroborate_016a_attachment_path

    payload = bytearray(2800)
    payload[0] = 2
    root, member = 101, 201
    path = "Files/Attachments/test.txt"
    encoded = ("~/" + path + "\0").encode("utf-16-le")
    for at in (100, 1350):
        for d in (0, 20, 160, 188):
            struct.pack_into("<I", payload, at + d, member)
        for d in (12, 28, 48, 76, 112, 132):
            struct.pack_into("<I", payload, at + d, root)
        payload[at + 1111:at + 1111 + len(encoded)] = encoded
    assert corroborate_016a_attachment_path(payload, path, root, member) == ((100, 1211), (1350, 2461))
    assert not corroborate_016a_attachment_path(payload, path, root, member + 1)
    payload[1350 + 132] = 0
    assert not corroborate_016a_attachment_path(payload, path, root, member)


def test_reversed_inline_path_with_repeated_content_id_requires_matching_basename():
    from hxdecode.attachment import iter_inline_attachment_references

    cid = "example-cid"
    filename = "document-image.png"
    path = "~/Files/fixture/Attachments/example-cid[1a2b3].png"
    gap = bytes(44) + b"\xff\xf8\x82\x12\0"
    payload = (filename + "\0" + path).encode("utf-16-le") + gap
    payload += (cid + ".png\0" + cid + "\0").encode("utf-16-le")
    assert list(iter_inline_attachment_references(payload, {cid}, variable_only=True)) == [(cid, filename, path)]
    assert list(iter_inline_attachment_references(payload, {cid})) == []
    bad_path = path.replace("example-cid[", "different[")
    wrong = payload.replace(path.encode("utf-16-le"), bad_path.encode("utf-16-le"))
    assert list(iter_inline_attachment_references(wrong, {cid}, variable_only=True)) == []


def test_prefix_one_inline_owner_requires_all_six_repetitions_near_the_path():
    import struct

    from hxdecode.attachment import decode_prefix_one_inline_owner

    payload = bytearray(900)
    payload[:16] = bytes.fromhex("01000000f00105000000000000003700")
    path = "Files/test/Attachments/image.png"
    at = 90
    for distance in (0, 20, 28, 48, 68, 554):
        struct.pack_into("<I", payload, at + distance, 101)
    encoded = ("~/" + path + "\0").encode("utf-16-le")
    payload[at + 674:at + 674 + len(encoded)] = encoded
    assert decode_prefix_one_inline_owner(payload, 101, path) == at
    payload[at + 554] = 0
    assert decode_prefix_one_inline_owner(payload, 101, path) is None


def test_rich_slot_media_descriptor_requires_both_ids_exact_size_and_path():
    from hxdecode.attachment import corroborate_rich_slot_attachment_media_type

    identifier = bytes(range(1, 73))
    relative_path = "Files/00/01/Attachments/example.bin"
    media = "application/octet-stream"
    size = 4132
    marker = 400
    payload = bytearray(1000)
    payload[:4] = b"\x02\0\0\0"
    payload[marker - 302:marker - 298] = size.to_bytes(4, "little")
    payload[marker - 72:marker] = identifier
    encoded = (media + "\0").encode("utf-16le")
    payload[marker:marker + len(encoded)] = encoded
    payload[marker + 70:marker + 142] = identifier
    path = ("~/" + relative_path + "\0").encode("utf-16le")
    payload[marker + 425:marker + 425 + len(path)] = path

    assert corroborate_rich_slot_attachment_media_type(bytes(payload), relative_path, identifier, size) == media
    assert corroborate_rich_slot_attachment_media_type(bytes(payload), relative_path, identifier, size + 1) is None
    assert corroborate_rich_slot_attachment_media_type(bytes(payload), relative_path + ".bak", identifier, size) is None
    payload[marker + 70] = 0
    assert corroborate_rich_slot_attachment_media_type(bytes(payload), relative_path, identifier, size) is None


def test_rich_slot_descriptor_uses_encoded_media_length_and_first_path():
    from hxdecode.attachment import corroborate_rich_slot_attachment_media_type

    identifier = bytes(range(1, 73))
    relative_path = "Files/00/01/Attachments/example.xlsx"
    media = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    size = 4812
    marker = 400
    payload = bytearray(1200)
    payload[:4] = bytes(4)
    payload[marker - 302:marker - 294] = size.to_bytes(8, "little")
    payload[marker - 72:marker] = identifier
    encoded = (media + "\0").encode("utf-16le")
    payload[marker:marker + len(encoded)] = encoded
    second = marker + len(encoded) + 20
    payload[second:second + 72] = identifier
    path = ("~/" + relative_path + "\0").encode("utf-16le")
    payload[1000:1000 + len(path)] = path

    assert corroborate_rich_slot_attachment_media_type(bytes(payload), relative_path, identifier, size) == media
    other = "~/Files/00/02/Attachments/other.xlsx\0".encode("utf-16le")
    payload[800:800 + len(other)] = other
    assert corroborate_rich_slot_attachment_media_type(bytes(payload), relative_path, identifier, size) is None


def test_rich_slot_filename_requires_an_exact_field_and_matching_extension():
    from hxdecode.attachment import corroborate_rich_slot_attachment_descriptor

    identifier = bytes(range(1, 73))
    size = 600
    relative_path = "Files/00/01/Attachments/local.pdf"
    media = "application/pdf"
    payload = bytearray(1000)
    payload[:4] = b"\x02\0\0\0"
    marker = 400
    payload[marker - 302:marker - 294] = size.to_bytes(8, "little")
    payload[marker - 72:marker] = identifier
    encoded = (media + "\0").encode("utf-16le")
    payload[marker:marker + len(encoded)] = encoded
    second = marker + len(encoded) + 20
    payload[second:second + 72] = identifier
    path = ("~/" + relative_path + "\0").encode("utf-16le")
    payload[850:850 + len(path)] = path

    filename = "Original.pdf\0".encode("utf-16le")
    payload[850 - len(filename):850] = filename
    assert corroborate_rich_slot_attachment_descriptor(bytes(payload), relative_path, identifier, size) == (
        media, "Original.pdf",
    )

    wrong_name = "Original.png\0".encode("utf-16le")
    payload[850 - len(wrong_name):850] = wrong_name
    assert corroborate_rich_slot_attachment_descriptor(bytes(payload), relative_path, identifier, size) == (
        media, None,
    )


def test_adjacent_attachment_filename_requires_unique_path_proximity():
    from hxdecode.attachment import decode_adjacent_attachment_filename

    path = "Files/42/cache.pdf"
    record = "Report.pdf\0~/Files/42/cache.pdf\0".encode("utf-16-le")
    assert decode_adjacent_attachment_filename(record, path) == "Report.pdf"
    assert decode_adjacent_attachment_filename(record + "Other.pdf\0~/Files/42/cache.pdf\0".encode("utf-16-le"), path) is None
    assert decode_adjacent_attachment_filename("Report.txt\0~/Files/42/cache.pdf\0".encode("utf-16-le"), path) is None
    assert decode_adjacent_attachment_filename("Report.pdf\0\0~/Files/42/cache.pdf\0".encode("utf-16-le"), path) is None
