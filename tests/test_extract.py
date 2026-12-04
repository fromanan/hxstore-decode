

def test_rich_recipients_require_complete_adjacent_pairs_and_expected_count():
    import struct

    from hxdecode.constants import DOTNET_SENTINEL, DOTNET_TICKS_MIN
    from hxdecode.extract import decode_rich_recipient_candidates

    addresses = "first@example.test\0First Person\0second@example.test\0Second Person"
    timestamp = DOTNET_SENTINEL + struct.pack("<Q", DOTNET_TICKS_MIN) + DOTNET_SENTINEL
    prefix = b"\x02\0\0\0<html><body>Body</body></html>"
    payload = prefix + addresses.encode("utf-16-le") + timestamp
    for record_format in (0x0260, 0x02B0, 0x02B1, 0x209F0):
        assert decode_rich_recipient_candidates(record_format, payload, 2) == (
            ("first@example.test", "First Person"), ("second@example.test", "Second Person")
        )
    assert decode_rich_recipient_candidates(0x02B0, payload, 1) == ()
    assert decode_rich_recipient_candidates(0x02B0, payload, 3) == ()
    assert decode_rich_recipient_candidates(0x02B0, payload, 3, allow_partial=True) == ()
    metadata = ("Fixture One\0Fixture Two\0Fixture Three\0" + addresses).encode("utf-16-le")
    assert len(decode_rich_recipient_candidates(0x02B0, prefix + metadata + timestamp, 3, allow_partial=True)) == 2
    assert decode_rich_recipient_candidates(0x02B0, payload, 1, allow_partial=True) == ()
    assert decode_rich_recipient_candidates(0x10013, payload, 2) == ()
    assert decode_rich_recipient_candidates(0x209F0, prefix + metadata + timestamp, 3, allow_partial=True) == ()

    extended_anchor = bytearray(560)
    extended_anchor[:8] = DOTNET_SENTINEL
    for offset in (8, 16, 448, 552):
        struct.pack_into("<Q", extended_anchor, offset, DOTNET_TICKS_MIN)
    assert len(decode_rich_recipient_candidates(0x02B0, payload[:-len(timestamp)] + extended_anchor, 2)) == 2

    broken = prefix + addresses.replace("test\0First", "test\0\0First").encode("utf-16-le") + timestamp
    assert decode_rich_recipient_candidates(0x02B0, broken, 2) == ()



def test_oof_fields_use_the_typed_envelope_instead_of_neighboring_mail():
    from hxdecode.extract import decode_out_of_office_fields

    strings = [
        "IPM.Note", "mailbox@example.test", "Unrelated preview",
        "IPM.Note", "steve@example.test", "I am away.", "Steve Example", "Mailbox",
        "Fixture topic", "Fixture topic", "IPM.Notesteve@example.test", "Steve Example",
        "IPM.Note", "IPM.Note.Rules.OofTemplate.Microsoft", "mailbox@example.test", "mailbox@example.test",
    ]
    import struct
    from hxdecode.constants import DOTNET_SENTINEL, DOTNET_TICKS_MIN

    marker = "IPM.Note.Rules.OofTemplate.Microsoft".encode("utf-16-le")
    payload = marker.ljust(303, b"\0") + DOTNET_SENTINEL + struct.pack("<Q", DOTNET_TICKS_MIN) + DOTNET_SENTINEL
    fields = decode_out_of_office_fields(strings, 0x108F1, payload)
    assert (fields.sender_address, fields.sender_name, fields.topic, fields.preview) == (
        "steve@example.test", "Steve Example", "Fixture topic", "I am away.",
    )
    assert fields.recipient_address == "mailbox@example.test"
    assert fields.display_time is not None
    assert decode_out_of_office_fields(strings, 0x108F1, payload[:-1]).display_time is None
    assert decode_out_of_office_fields(strings[:-1], 0x108F1) is None
    assert decode_out_of_office_fields(strings, 0x02B0) is None
