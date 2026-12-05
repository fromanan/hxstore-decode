import struct

from hxdecode.folder import (
    decode_folder_record_id_field, decode_message_folder_reference, iter_811f3_folder_identities, iter_folder_root_member_ids,
    iter_01ae_folder_references, iter_prefix_one_folder_identities,
)


def test_folder_root_member_requires_the_complete_repeated_group():
    data = bytearray(900)
    for distance in (0, 20, 256, 284, 312, 340, 696, 724, 744, 772):
        struct.pack_into("<I", data, 64 + distance, 91)

    assert list(iter_folder_root_member_ids(0x06B0, data, {91, 92})) == [(91, 64)]
    assert list(iter_folder_root_member_ids(0x607F1, data, {91})) == [(91, 64)]
    assert list(iter_folder_root_member_ids(0x0190, data, {91})) == [(91, 64)]
    assert list(iter_folder_root_member_ids(None, data, {91}, source_kind="blob")) == [(91, 64)]
    assert list(iter_folder_root_member_ids(None, data, {91})) == []
    assert list(iter_folder_root_member_ids(0x02B0, data, {91})) == []
    assert list(iter_folder_root_member_ids(0x06B0, data[:839], {91})) == []


def header():
    data = bytearray(1600)
    struct.pack_into("<IIHHI", data, 8, 2, 1600, 6, 0x0570, 17)
    struct.pack_into("<H", data, 44, 0xBF)
    struct.pack_into("<I", data, 48, 42)
    return data


def test_supports_both_folder_reference_layouts():
    for offset in (1182, 1520):
        data = header()
        struct.pack_into("<IIII", data, offset, 91, 0, 2, 42)
        assert decode_message_folder_reference(17, data) == (42, 91, offset)


def test_rejects_wrong_account_wrong_type_and_conflicting_layouts():
    data = header()
    struct.pack_into("<IIII", data, 1182, 91, 0, 2, 43)
    assert decode_message_folder_reference(17, data) is None
    struct.pack_into("<IIII", data, 1182, 91, 0, 2, 42)
    struct.pack_into("<IIII", data, 1520, 92, 0, 2, 42)
    assert decode_message_folder_reference(17, data) is None
    struct.pack_into("<IIII", data, 1520, 91, 0, 2, 42)
    assert decode_message_folder_reference(17, data) == (42, 91, 1182)
    struct.pack_into("<H", data, 44, 0x4D)
    assert decode_message_folder_reference(17, data) is None


def test_folder_record_id_field_requires_typed_header_and_nonzero_id():
    data = header()
    struct.pack_into("<I", data, 36, 91)
    assert decode_folder_record_id_field(17, data) is None
    struct.pack_into("<H", data, 44, 0x4D)
    assert decode_folder_record_id_field(17, data) == (42, 91)
    assert decode_folder_record_id_field(18, data) is None
    assert decode_folder_record_id_field(17, data[:63]) is None
    struct.pack_into("<I", data, 36, 17)
    assert decode_folder_record_id_field(17, data) == (42, 17)
    struct.pack_into("<I", data, 36, 0)
    assert decode_folder_record_id_field(17, data) is None


def test_811f3_folder_identity_requires_exact_id_and_pointer():
    data = bytearray(224_142)
    token = b"a" * 89
    data[300:389] = token
    data[750:839] = token
    struct.pack_into("<IIII", data, 198, 91, 0, 2, 42)
    struct.pack_into("<IIII", data, 648, 91, 0, 1, 42)
    assert list(iter_811f3_folder_identities(0x811F3, data, {token})) == [(42, 91, token, 198, 300)]
    assert list(iter_811f3_folder_identities(0x811F4, data, {token})) == []
    assert list(iter_811f3_folder_identities(0x811F3, data[:-1], {token})) == []


def test_prefix_one_folder_identity_requires_repeated_root_and_length_marker():
    data = bytearray(600)
    data[0] = 1
    for offset in (39, 59, 67):
        struct.pack_into("<I", data, offset, 42)
    identity = b"a" * 89
    for offset, length in ((100, 89), (350, 88)):
        struct.pack_into("<III", data, offset, 57, 0, length)
        data[offset + 12:offset + 101] = identity
    assert list(iter_prefix_one_folder_identities(42, data, {identity})) == [(57, identity, 100)]
    assert list(iter_prefix_one_folder_identities(43, data, {identity})) == []


def test_01ae_folder_references_require_typed_envelope_and_length_field():
    data = header()
    data = data[:650]
    struct.pack_into("<II", data, 8, 1, 642)
    struct.pack_into("<H", data, 44, 0x01AE)
    identity = b"a" * 89
    data[200:289] = identity
    data[350:439] = identity
    struct.pack_into("<I", data, 196, 89)
    struct.pack_into("<I", data, 346, 88)
    assert list(iter_01ae_folder_references(17, data, {identity}, source_kind="record_slot")) == [
        (identity, 200),
    ]
    assert list(iter_01ae_folder_references(17, data, {identity}, source_kind="blob")) == []
