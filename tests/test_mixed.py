import struct

from hxdecode.mixed import decode_mixed_header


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
