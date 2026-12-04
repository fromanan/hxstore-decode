

def test_rich_folder_reference_requires_repeated_timestamp_and_exact_pointer_layout():
    import struct
    from hxdecode.constants import DOTNET_SENTINEL, DOTNET_TICKS_MIN
    from hxdecode.folder import decode_rich_message_folder_reference

    data = bytearray(700)
    anchor = 30
    data[anchor:anchor + 8] = DOTNET_SENTINEL
    data[anchor + 16:anchor + 24] = DOTNET_SENTINEL
    struct.pack_into("<Q", data, anchor + 8, DOTNET_TICKS_MIN)
    struct.pack_into("<Q", data, anchor + 552, DOTNET_TICKS_MIN)
    struct.pack_into("<IIII", data, anchor + 628, 7, 0, 2, 9)
    assert decode_rich_message_folder_reference(data) == (9, 7, anchor + 628)
    struct.pack_into("<I", data, anchor + 636, 3)
    assert decode_rich_message_folder_reference(data) is None
    struct.pack_into("<I", data, anchor + 636, 2)
    data[anchor + 552] ^= 1
    assert decode_rich_message_folder_reference(data) is None


def test_short_slot_folder_pointer_requires_two_independent_account_root_copies():
    import struct
    from hxdecode.constants import DOTNET_SENTINEL, DOTNET_TICKS_MIN
    from hxdecode.folder import decode_rich_message_folder_reference

    data = bytearray(800)
    anchor = 311
    struct.pack_into("<I", data, 0, 1)
    data[anchor:anchor + 8] = DOTNET_SENTINEL
    data[anchor + 16:anchor + 24] = DOTNET_SENTINEL
    for delta in (8, 456):
        struct.pack_into("<Q", data, anchor + delta, DOTNET_TICKS_MIN)
    for delta in (-24, -8):
        struct.pack_into("<I", data, anchor + delta, 9)
    struct.pack_into("<IIII", data, anchor + 316, 7, 0, 2, 9)
    assert decode_rich_message_folder_reference(data, 0x108F1) == (9, 7, anchor + 316)
    assert decode_rich_message_folder_reference(data, 0x104FD) == (9, 7, anchor + 316)
    assert decode_rich_message_folder_reference(data, 0x02B0) is None
    struct.pack_into("<I", data, anchor - 8, 10)
    assert decode_rich_message_folder_reference(data, 0x108F1) is None


def test_rich_slot_accepts_adjacent_date_only_with_repeated_receive_ticks():
    import struct
    from hxdecode.constants import DOTNET_SENTINEL, DOTNET_TICKS_MIN
    from hxdecode.extract import decode_rich_message_times
    from hxdecode.folder import decode_rich_message_folder_reference

    data = bytearray(800)
    anchor = 100
    struct.pack_into("<I", data, 0, 2)
    data[anchor:anchor + 8] = DOTNET_SENTINEL
    for offset, ticks in ((8, DOTNET_TICKS_MIN + 20), (16, DOTNET_TICKS_MIN + 30),
                          (448, DOTNET_TICKS_MIN), (552, DOTNET_TICKS_MIN + 20)):
        struct.pack_into("<Q", data, anchor + offset, ticks)
    struct.pack_into("<IIII", data, anchor + 628, 7, 0, 2, 9)
    assert decode_rich_message_folder_reference(data, 0x02B0) == (9, 7, anchor + 628)
    assert decode_rich_message_times(0x02B0, data) is not None
    assert decode_rich_message_folder_reference(data, 0x03B0) is None
    data[anchor + 552] ^= 1
    assert decode_rich_message_folder_reference(data, 0x02B0) is None
