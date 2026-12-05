import struct

from hxdecode.mixed import (
    decode_01ad_prefix_eight_reference, decode_calendar_0172_reference, decode_prefix_one_member_reference, decode_0049_alternate_reference, decode_00aa_folder_reference, decode_0219_address, decode_mixed_chain_header, decode_mixed_chain_repeated_id, decode_mixed_header, iter_033c_container_members, iter_811f3_container_members, iter_811f3_repeated_mail_items,
    iter_mixed_chain_repeated_ids, iter_mixed_root_members, iter_search_session_rows,
)


def header(object_type=0x4D):
    data = bytearray(64)
    struct.pack_into("<IIHHI", data, 8, 2, 1234, 6, 0x0570, 17)
    struct.pack_into("<H", data, 44, object_type)
    struct.pack_into("<I", data, 48, 42)
    return data


def test_validates_and_decodes_mixed_header():
    entry = decode_mixed_header(17, header())
    assert (entry.object_name, entry.account_root_id, entry.entry_count, entry.declared_size) == ("folder", 42, 2, 1234)
    assert decode_mixed_header(17, header(0x2A8)).object_name is None


def test_rejects_wrong_id_short_data_and_invalid_signature():
    assert decode_mixed_header(99, header()) is None
    assert decode_mixed_header(17, header()[:-1]) is None
    data = header()
    data[18] ^= 1
    assert decode_mixed_header(17, data) is None


def test_mixed_chain_header_requires_matching_entry_count_and_envelope_size():
    slot = header(0x02A8)
    struct.pack_into("<I", slot, 12, len(slot) - 8)
    assert decode_mixed_chain_header(17, slot, source_kind="record_slot") == decode_mixed_header(17, slot)
    assert decode_mixed_chain_header(17, slot, source_kind="blob") is None
    assert decode_mixed_chain_header(17, slot + bytes(8), source_kind="blob")
    assert decode_mixed_chain_header(17, slot[:-1], source_kind="record_slot") is None

    struct.pack_into("<I", slot, 8, 3)
    assert decode_mixed_header(17, slot)
    assert decode_mixed_chain_header(17, slot, source_kind="record_slot") is None


def test_mixed_chain_repeated_id_requires_four_agreeing_fields():
    slot = header(0x02A8) + bytes(224)
    struct.pack_into("<I", slot, 12, len(slot) - 8)
    for offset in (144, 164, 256, 284):
        struct.pack_into("<I", slot, offset, 57)
    assert decode_mixed_chain_repeated_id(17, slot, source_kind="record_slot") == 57
    struct.pack_into("<I", slot, 284, 58)
    assert decode_mixed_chain_repeated_id(17, slot, source_kind="record_slot") is None


def test_mixed_chain_repeated_ids_find_complete_groups_at_variable_offsets():
    slot = header(0x02A8) + bytes(576)
    struct.pack_into("<I", slot, 12, len(slot) - 8)
    for start, record_id, relative_offsets in (
        (144, 57, (0, 20, 112, 140)),
        (321, 58, (0, 20, 112, 140)),
        (480, 59, (0, 20, 112)),
    ):
        for delta in relative_offsets:
            struct.pack_into("<I", slot, start + delta, record_id)
    assert list(iter_mixed_chain_repeated_ids(17, slot, {57, 58, 59}, source_kind="record_slot")) == [
        (57, 144), (58, 321),
    ]


def test_mixed_chain_02a5_requires_all_eight_repeated_fields():
    slot = header(0x02A5) + bytes(320)
    struct.pack_into("<II", slot, 8, 5, len(slot) - 8)
    for delta in (0, 20, 112, 140, 160, 188, 208, 236):
        struct.pack_into("<I", slot, 144 + delta, 57)
    assert list(iter_mixed_chain_repeated_ids(17, slot, {57}, source_kind="record_slot")) == [(57, 144)]
    struct.pack_into("<I", slot, 380, 58)
    assert list(iter_mixed_chain_repeated_ids(17, slot, {57}, source_kind="record_slot")) == []


def test_mixed_chain_02bd_requires_three_entries():
    slot = header(0x02BD)
    struct.pack_into("<I", slot, 12, len(slot) - 8)
    assert decode_mixed_chain_header(17, slot, source_kind="record_slot") is None
    struct.pack_into("<I", slot, 8, 3)
    assert decode_mixed_chain_header(17, slot, source_kind="record_slot")


def test_section_headers_require_validated_envelope_and_bounded_matching_lengths():
    import struct
    from hxdecode.mixed import MixedSectionHeader, iter_mixed_section_headers

    data = bytearray(64)
    struct.pack_into("<IIHHI", data, 8, 1, 120, 6, 0x0570, 21)
    struct.pack_into("<H", data, 44, 0x00BF)
    marker = bytes.fromhex("00010000000001")
    valid = marker + struct.pack("<IHHIHH", 4, 5, 0x60F, 4, 0, 0xC9) + b"data"
    invalid = marker + struct.pack("<IHHIHH", 500, 5, 0x31E, 500, 0, 0x16A)
    repeated_wrong = marker + struct.pack("<IHHIHH", 1, 5, 1, 2, 0, 1) + b"x"
    data = bytes(data) + valid + invalid + repeated_wrong
    assert list(iter_mixed_section_headers(21, data)) == [MixedSectionHeader(71, 4, 0x60F, 0xC9)]
    assert not list(iter_mixed_section_headers(22, data))


def test_message_times_require_validated_main_message_section():
    from datetime import datetime, timezone

    from hxdecode.mixed import MixedMessageTimes, decode_mixed_message_times

    data = bytearray(1100)
    struct.pack_into("<IIHHI", data, 8, 1, len(data), 6, 0x0570, 21)
    struct.pack_into("<H", data, 44, 0x00BF)
    data[263:270] = bytes.fromhex("00010000000001")
    struct.pack_into("<IHHIHH", data, 270, 800, 5, 0x060F, 800, 0, 0x00C9)
    epoch = datetime(1, 1, 1, tzinfo=timezone.utc)
    sent = datetime(2026, 12, 4, 15, 10, 2, 123456, tzinfo=timezone.utc)
    received = sent.replace(second=4)
    for offset, timestamp in ((1002, sent), (562, received)):
        delta = timestamp - epoch
        ticks = (delta.days * 86400 + delta.seconds) * 10_000_000 + delta.microseconds * 10 + 9
        struct.pack_into("<Q", data, offset, ticks)
    assert decode_mixed_message_times(21, data) == MixedMessageTimes(sent, received)
    assert decode_mixed_message_times(22, data) is None
    assert decode_mixed_message_times(21, data[:1010]) is None
    assert decode_mixed_message_times(21, data[:1010], allow_prefix=True) == MixedMessageTimes(sent, received)
    assert decode_mixed_message_times(21, data[:1009], allow_prefix=True) is None
    struct.pack_into("<Q", data, 562, (1 << 64) - 1)
    assert decode_mixed_message_times(21, data) == MixedMessageTimes(sent, None)


def test_rich_slot_times_require_matching_received_value_and_known_format():
    from datetime import datetime, timezone

    from hxdecode.constants import DOTNET_SENTINEL
    from hxdecode.extract import MessageTimes, decode_rich_message_times

    data = bytearray(600)
    anchor = 20
    received = datetime(2026, 12, 4, 15, 10, 4, tzinfo=timezone.utc)
    sent = received.replace(second=2)
    epoch = datetime(1, 1, 1, tzinfo=timezone.utc)
    for offset, date in ((8, received), (448, sent), (552, received)):
        delta = date - epoch
        struct.pack_into("<Q", data, anchor + offset, (delta.days * 86400 + delta.seconds) * 10_000_000)
    data[anchor:anchor + 8] = DOTNET_SENTINEL
    data[anchor + 16:anchor + 24] = DOTNET_SENTINEL
    for record_format in (
        0x02B0, 0x0360, 0x04B0, 0x05B0, 0x104F1, 0x106F0, 0x108F1, 0x109F0, 0x10CF1, 0x210F4, 0x30FF1, 0x310F4, 0x507F1, 0x50FF1, 0x510F4,
    ):
        assert decode_rich_message_times(record_format, data) == MessageTimes(sent, received)
    assert decode_rich_message_times(0x10013, data) is None
    data[anchor + 552] ^= 1
    assert decode_rich_message_times(0x02B0, data) is None


def test_unclassified_folder_witness_requires_exact_repeated_ids():
    from hxdecode.mixed import iter_unclassified_folder_references

    data = bytearray(64)
    struct.pack_into("<IIHHI", data, 8, 1, 450, 6, 0x0570, 17)
    struct.pack_into("<H", data, 44, 0x00C9)
    payload = bytearray(600)
    struct.pack_into("<I", payload, 224, 42)
    struct.pack_into("<I", payload, 244, 42)
    struct.pack_into("<I", payload, 328, 43)
    struct.pack_into("<I", payload, 348, 44)
    guid = "01234567-89ab-cdef-0123-456789abcdef"
    payload[422:494] = guid.encode("utf-16-le")
    data += bytes.fromhex("00010000000001")
    data += struct.pack("<IHHIHH", len(payload), 5, 0x01B2, len(payload), 0, 0x01B1)
    data += payload
    [ref] = iter_unclassified_folder_references(17, bytes(data))
    assert (ref.folder_record_id, ref.first_payload_offset, ref.repeated_payload_offset) == (42, 224, 244)
    assert (ref.section_guid, ref.section_guid_payload_offset) == (guid, 422)
    assert not list(iter_unclassified_folder_references(18, bytes(data)))

    payload[494:496] = "a".encode("utf-16-le")
    payload[512:584] = guid.encode("utf-16-le")
    data[-len(payload):] = payload
    [ref] = iter_unclassified_folder_references(17, bytes(data))
    assert (ref.section_guid, ref.section_guid_payload_offset) == (guid, 512)


def test_small_metadata_slot_requires_three_self_id_witnesses():
    from hxdecode.mixed import has_small_metadata_slot_identity

    record_id = 123456
    payload = bytearray(71)
    payload[:4] = b"\x01\0\0\0"
    for offset in (39, 59, 67):
        payload[offset:offset + 4] = record_id.to_bytes(4, "little")
    assert has_small_metadata_slot_identity(record_id, payload)
    assert not has_small_metadata_slot_identity(record_id, payload[:-1])
    payload[59] ^= 1
    assert not has_small_metadata_slot_identity(record_id, payload)


def test_small_metadata_reference_requires_separate_repeated_identifier():
    from hxdecode.mixed import decode_small_metadata_reference

    payload = bytearray(119)
    payload[0] = 1
    for offset in (39, 59, 67):
        payload[offset:offset + 4] = (123).to_bytes(4, "little")
    for offset in (87, 107, 115):
        payload[offset:offset + 4] = (456).to_bytes(4, "little")
    assert decode_small_metadata_reference(123, payload) == 456
    assert decode_small_metadata_reference(124, payload) is None
    payload[107] ^= 1
    assert decode_small_metadata_reference(123, payload) is None


def test_folder_guid_tail_checks_all_three_end_relative_fields():
    from hxdecode.mixed import decode_folder_guid_tail

    payload = bytearray(19000)
    guids = tuple(f"00000000-0000-0000-0000-{index:012d}" for index in range(3))
    for distance, guid in zip((18811, 9985, 4345), guids):
        start = len(payload) - distance
        payload[start:start + 72] = guid.encode("utf-16-le")
    assert decode_folder_guid_tail(payload) == guids
    assert decode_folder_guid_tail(payload[:-1]) == ()


def test_folder_listing_pairs_pointer_with_exact_known_remote_id():
    from hxdecode.folder import iter_listed_folder_identities

    data = bytearray(1500)
    struct.pack_into("<IIHHI", data, 8, 1, len(data), 6, 0x0570, 21)
    struct.pack_into("<H", data, 44, 0x004D)
    struct.pack_into("<I", data, 48, 22)
    struct.pack_into("<IIII", data, 80, 23, 0, 2, 22)
    identity = bytes(range(1, 90))
    data[1300:1389] = identity
    assert list(iter_listed_folder_identities(21, data, {identity})) == [(22, 23, identity, 80, 1300)]
    assert not list(iter_listed_folder_identities(20, data, {identity}))
    assert not list(iter_listed_folder_identities(21, data[:1388], {identity}))


def test_mixed_chain_0288_envelope_and_reciprocal_fields():
    target = header(0x0288) + bytes(78)
    struct.pack_into("<II", target, 8, 1, 134)
    assert decode_mixed_chain_header(17, target, source_kind="record_slot")
    assert decode_mixed_chain_header(17, target + bytes(8), source_kind="blob")
    struct.pack_into("<I", target, 12, 133)
    assert decode_mixed_chain_header(17, target[:-1], source_kind="record_slot") is None

    source = header(0x02A5) + bytes(320)
    struct.pack_into("<II", source, 8, 5, len(source) - 8)
    for delta in (0, 20, 112, 140):
        struct.pack_into("<I", source, 144 + delta, 57)
    assert list(iter_mixed_chain_repeated_ids(17, source, {57}, source_kind="record_slot")) == []
    options = {"source_kind": "record_slot", "target_object_type": 0x0288}
    assert list(iter_mixed_chain_repeated_ids(17, source, {57}, **options)) == [(57, 144)]
    struct.pack_into("<I", source, 284, 58)
    assert list(iter_mixed_chain_repeated_ids(17, source, {57}, **options)) == []


def test_033c_container_requires_observed_format_size_and_all_four_fields():
    slot = bytearray(224_142)
    for delta in (0, 20, 120, 148):
        struct.pack_into("<I", slot, 128 + delta, 57)
    for delta in (0, 20, 120):
        struct.pack_into("<I", slot, 700 + delta, 58)
    assert list(iter_033c_container_members(0x811F3, slot, {57, 58})) == [(57, 128)]
    assert list(iter_033c_container_members(0x811F3, slot[:-1], {57})) == []
    assert list(iter_033c_container_members(0x811F4, slot, {57})) == []


def test_811f3_repeated_mail_items_require_neighbor_and_second_list():
    data = bytearray(224_142)
    tokens = [bytes([v]) * 51 for v in range(1, 5)]
    for token, start, repeated in zip(tokens, (100, 216, 332, 900), (True, True, False, True)):
        data[start:start + 51] = token
        if repeated:
            data[start + 1206:start + 1257] = token
    assert list(iter_811f3_repeated_mail_items(0x811F3, data, tokens)) == [
        (tokens[0], 100, 1306), (tokens[1], 216, 1422),
    ]
    assert list(iter_811f3_repeated_mail_items(0x811F4, data, tokens)) == []


def test_811f3_container_members_distinguish_object_layouts():
    data = bytearray(224_142)
    for start, value, distances in (
        (64, 57, (0, 20, 160, 188, 208, 236)),
        (500, 58, (0, 20, 160, 188, 296, 324)),
        (1000, 59, (0, 20, 160, 188)),
    ):
        for distance in distances:
            struct.pack_into("<I", data, start + distance, value)
    assert list(iter_811f3_container_members(0x811F3, data, {57, 58, 59}, object_type=0x172)) == [(57, 64)]
    assert list(iter_811f3_container_members(0x811F3, data, {57, 58, 59}, object_type=0x1B0)) == [(58, 500)]


def test_mixed_root_member_groups_are_specific_to_slot_and_object_type():
    data = bytearray(700)
    for distance in (0, 20, 112, 140):
        struct.pack_into("<I", data, 128 + distance, 57)
    for distance in (0, 28):
        struct.pack_into("<I", data, 400 + distance, 58)
    assert list(iter_mixed_root_members(0x06B0, data, {57, 58}, object_type=0xAA)) == [(57, 128)]
    assert list(iter_mixed_root_members(0x607F1, data, {57, 58}, object_type=0xAA)) == [(57, 128)]
    assert list(iter_mixed_root_members(0x607F1, data, {58}, object_type=0x49)) == [(58, 400)]
    assert list(iter_mixed_root_members(0x06B0, data, {57, 58}, object_type=0x49)) == []


def test_0049_alternate_reference_checks_envelope_and_rejects_self():
    slot = header(0x49)
    struct.pack_into("<II", slot, 8, 1, len(slot) - 8)
    struct.pack_into("<I", slot, 36, 57)
    assert decode_0049_alternate_reference(17, slot, source_kind="record_slot") == (42, 57)
    assert decode_0049_alternate_reference(17, slot, source_kind="blob") is None
    struct.pack_into("<I", slot, 36, 17)
    assert decode_0049_alternate_reference(17, slot, source_kind="record_slot") is None


def test_00aa_folder_reference_requires_long_blob_and_both_id_copies():
    blob = header(0xAA)
    blob.extend(bytes(1224 - len(blob)))
    struct.pack_into("<II", blob, 8, 1, 1208)
    struct.pack_into("<I", blob, 378, 57)
    struct.pack_into("<I", blob, 398, 57)
    assert decode_00aa_folder_reference(17, blob, source_kind="blob") == (42, 57)
    assert decode_00aa_folder_reference(17, blob, source_kind="record_slot") is None
    assert decode_00aa_folder_reference(17, blob[:-1], source_kind="blob") is None
    struct.pack_into("<I", blob, 398, 58)
    assert decode_00aa_folder_reference(17, blob, source_kind="blob") is None


def test_811f3_search_members_require_adjacent_typed_rows_and_zero_word():
    data = bytearray(224_142)
    for offset, found, padding in ((100, 57, 0), (118, 58, 0), (136, 59, 1), (400, 60, 0), (500, 57, 0), (518, 58, 0)):
        struct.pack_into("<II", data, offset, found, padding)
    assert list(iter_811f3_container_members(0x811F3, data, {57, 58, 59, 60}, object_type=0x120)) == [
        (57, 100), (58, 118),
    ]


def test_0219_member_requires_four_references_in_mail_slot_layout():
    mail = bytearray(700)
    for delta in (0, 20, 120, 148):
        struct.pack_into("<I", mail, 128 + delta, 57)
    assert list(iter_mixed_root_members(0x02B0, mail, {57}, object_type=0x0219)) == [(57, 128)]
    assert list(iter_mixed_root_members(0x06B0, mail, {57}, object_type=0x0219)) == []
    struct.pack_into("<I", mail, 276, 58)
    assert list(iter_mixed_root_members(0x02B0, mail, {57}, object_type=0x0219)) == []


def test_0219_address_checks_typed_blob_and_termination():
    blob = header(0x219)
    blob.extend(bytes(794 - len(blob)))
    struct.pack_into("<II", blob, 8, 1, 778)
    address = "user@example.test"
    token = address.encode("utf-16-le")
    blob[380:380 + len(token)] = token
    assert decode_0219_address(17, blob, source_kind="blob") == address
    assert decode_0219_address(17, blob, source_kind="record_slot") is None
    blob[380:426] = b"a\0" * 23
    assert decode_0219_address(17, blob, source_kind="blob") is None


def test_prefix_one_member_reference_distinguishes_typed_forward_fields():
    e8 = header(0xE8)
    e8.extend(bytes(238 - len(e8)))
    struct.pack_into("<II", e8, 8, 1, 230)
    struct.pack_into("<I", e8, 36, 57)
    assert decode_prefix_one_member_reference(17, e8, source_kind="record_slot") == 57
    assert decode_prefix_one_member_reference(17, e8[:-1], source_kind="record_slot") is None
    ae = header(0x1AE)
    struct.pack_into("<II", ae, 8, 1, len(ae) - 8)
    assert decode_prefix_one_member_reference(17, ae, source_kind="record_slot") == 42


def test_prefix_one_member_pairs_require_the_root_identity_and_both_copies():
    from hxdecode.blob import iter_prefix_one_member_pairs

    payload = bytearray(300)
    payload[0] = 1
    for p in (39, 59, 67):
        struct.pack_into("<I", payload, p, 42)
    for p in (100, 128):
        struct.pack_into("<I", payload, p, 57)
    struct.pack_into("<I", payload, 200, 58)
    assert list(iter_prefix_one_member_pairs(payload, 42, {57, 58})) == [(57, 100)]
    assert list(iter_prefix_one_member_pairs(payload, 43, {57, 58})) == []


def test_calendar_0172_reference_requires_expected_envelope_and_repeated_id():
    slot = header(0x68)
    slot.extend(bytes(1202 - len(slot)))
    struct.pack_into("<I", slot, 12, 1194)
    for offset in (56, 653):
        struct.pack_into("<I", slot, offset, 57)
    assert decode_calendar_0172_reference(17, slot) == (42, 57)
    assert decode_calendar_0172_reference(17, slot[:-1]) is None
    struct.pack_into("<I", slot, 653, 58)
    assert decode_calendar_0172_reference(17, slot) is None


def test_fixed_size_unclassified_mixed_envelopes():
    for object_type, declared in ((0x01AD, 148), (0x8008, 340)):
        blob = header(object_type)
        blob.extend(bytes(declared + 16 - len(blob)))
        struct.pack_into("<II", blob, 8, 1, declared)
        assert decode_mixed_chain_header(17, blob, source_kind="blob")
        assert decode_mixed_chain_header(17, blob[:-8], source_kind="record_slot")
        struct.pack_into("<I", blob, 12, declared - 1)
        assert decode_mixed_chain_header(17, blob[:-1], source_kind="blob") is None


def test_8008_extended_root_requires_independent_slot_and_repeated_member():
    from hxdecode.blob import corroborate_8008_extended_root

    slot = bytearray(25_670)
    slot[0] = 1
    for offset in (39, 67):
        struct.pack_into("<I", slot, offset, 42)
    blob = slot + bytes(282)
    for offset in (0, 20, 112, 140, 250, 272):
        struct.pack_into("<I", blob, 25_664 + offset, 57)
    assert corroborate_8008_extended_root(slot, blob, 42, 57) == 25_664
    blob[1000] = 1
    assert corroborate_8008_extended_root(slot, blob, 42, 57) is None
    blob[1000] = 0
    blob[25_664 + 272] = 0
    assert corroborate_8008_extended_root(slot, blob, 42, 57) is None


def test_top_level_00c9_requires_one_entry_and_matching_envelope_length():
    slot = header(0xC9)
    struct.pack_into("<II", slot, 8, 1, len(slot) - 8)
    assert decode_mixed_chain_header(17, slot, source_kind="record_slot")
    assert decode_mixed_chain_header(17, slot, source_kind="blob") is None
    struct.pack_into("<I", slot, 8, 2)
    assert decode_mixed_chain_header(17, slot, source_kind="record_slot") is None


def test_811f3_root_blob_requires_search_span_and_close_full_copy():
    from hxdecode.blob import corroborate_811f3_root_blob

    slot = bytearray(224_142)
    slot[0] = 8
    for offset in (39, 59, 67):
        struct.pack_into("<I", slot, offset, 42)
    blob = slot + bytes(8)
    blob[5000] = 1
    assert corroborate_811f3_root_blob(slot, blob, 42, 200) == 1
    blob[201] = 1
    assert corroborate_811f3_root_blob(slot, blob, 42, 200) is None
    blob[201] = 0
    blob[6000:6200] = b"x" * 200
    assert corroborate_811f3_root_blob(slot, blob, 42, 200) is None


def test_prefix_eight_header_id_requires_padding_and_all_three_copies():
    from hxdecode.blob import decode_prefix_eight_header_id

    blob = bytearray(100)
    blob[0] = 8
    for offset in (39, 59, 67):
        struct.pack_into("<I", blob, offset, 42)
    assert decode_prefix_eight_header_id(blob) == 42
    blob[14] = 2
    assert decode_prefix_eight_header_id(blob) is None
    blob[14] = 1
    blob[67] = 43
    assert decode_prefix_eight_header_id(blob) is None


def test_01ad_prefix_eight_reference_requires_both_unaligned_header_words():
    slot = header(0x01AD)
    slot.extend(bytes(156 - len(slot)))
    struct.pack_into("<II", slot, 8, 1, 148)
    for offset in (46, 54):
        struct.pack_into("<I", slot, offset, 57)
    assert decode_01ad_prefix_eight_reference(17, slot, source_kind="record_slot") == 57
    slot[54] = 58
    assert decode_01ad_prefix_eight_reference(17, slot, source_kind="record_slot") is None


def test_prefix_eight_member_checks_root_and_complete_repeated_field_group():
    from hxdecode.blob import corroborate_prefix_eight_member

    payload = bytearray(700)
    payload[0] = 8
    for offset in (39, 59, 67):
        struct.pack_into("<I", payload, offset, 42)
    for delta in (0, 263, 375, 403):
        struct.pack_into("<I", payload, 100 + delta, 57)
    assert corroborate_prefix_eight_member(payload, 42, 57) == 100
    assert corroborate_prefix_eight_member(payload, 43, 57) is None
    payload[503] = 58
    assert corroborate_prefix_eight_member(payload, 42, 57) is None


def test_prefix_eight_refiner_documents_require_typed_shape_and_termination():
    from hxdecode.blob import iter_prefix_eight_refiner_documents

    blob = bytearray(200)
    blob[0] = 8
    for offset in (39, 59, 67):
        struct.pack_into("<I", blob, offset, 42)
    refiner = '{"FolderRefiner":{"Field":"folder","FieldName":"Folder"},' \
              '"DateTimeReceivedRefiner":{"Field":"received","FieldName":"Received"}}'
    blob.extend(refiner.encode("utf-16-le") + b"\0\0")
    assert [offset for offset, _ in iter_prefix_eight_refiner_documents(blob, 42)] == [200]
    assert list(iter_prefix_eight_refiner_documents(blob[:-2], 42)) == []
    assert list(iter_prefix_eight_refiner_documents(blob, 43)) == []


def test_search_session_rows_work_for_short_prefix_eight_copies():
    data = bytearray(1000)
    for offset, identifier in ((100, 57), (118, 58), (136, 59), (800, 60)):
        struct.pack_into("<II", data, offset, identifier, 0)
    assert list(iter_search_session_rows(data, {57, 58, 60})) == [(57, 100), (58, 118)]
    assert list(iter_search_session_rows(data, {57, 60})) == []


def test_mixed_016a_attachment_reference_requires_repeated_self_id():
    from hxdecode.mixed import decode_mixed_chain_header

    member, root = 101, 201
    payload = bytearray(142)
    struct.pack_into("<IIHHI", payload, 8, 1, 134, 6, 0x0570, member)
    struct.pack_into("<H", payload, 44, 0x016A)
    struct.pack_into("<I", payload, 48, root)
    for offset in (36, 87):
        struct.pack_into("<I", payload, offset, member)
    for source_kind, data in (("record_slot", payload), ("blob", payload + bytes(8))):
        header = decode_mixed_chain_header(member, data, source_kind=source_kind)
        assert header is not None and header.object_name == "attachment_reference"
        assert header.account_root_id == root
    payload[87] = 0
    assert decode_mixed_chain_header(member, payload, source_kind="record_slot") is None



def test_016a_reference_copy_preserves_the_opaque_word_and_common_core():
    from hxdecode.mixed import decode_016a_attachment_reference

    payload = bytearray(142)
    member, root, opaque = 101, 201, 301
    struct.pack_into("<IIHHI", payload, 8, 1, 134, 6, 0x0570, member)
    for offset, value in ((36, member), (48, root), (87, member), (132, opaque)):
        struct.pack_into("<I", payload, offset, value)
    struct.pack_into("<H", payload, 44, 0x016A)
    expected = (root, opaque, bytes(payload))
    assert decode_016a_attachment_reference(member, bytes(payload), source_kind="record_slot") == expected
    assert decode_016a_attachment_reference(member, bytes(payload) + bytes(8), source_kind="blob") == expected
    assert decode_016a_attachment_reference(member, bytes(payload) + b"\x01" + bytes(7), source_kind="blob") is None
