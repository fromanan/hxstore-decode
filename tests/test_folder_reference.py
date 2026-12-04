import struct

from hxdecode.folder import decode_message_folder_reference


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
