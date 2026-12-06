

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


def test_large_rich_recipient_run_requires_exact_count_and_separator(monkeypatch):
    from hxdecode import extract

    prefix = b"\x02\0\0\0<html></html>"
    separator = bytes(299) + b"\xff" * 115
    start = "one@example.test\0First Name".encode("utf-16-le")
    end = "two@example.test\0Second Name".encode("utf-16-le")
    trail = b"\0\0\0\0\0\0\x02\0"
    monkeypatch.setattr(extract, "find_rich_time_block", lambda *_: (len(prefix),))
    assert len(extract.decode_large_rich_recipient_run(prefix + start + separator + end + trail, 2)) == 2
    assert extract.decode_large_rich_recipient_run(prefix + start + separator + end + trail, 3) == ()
    assert extract.decode_large_rich_recipient_run(prefix + start + separator[:-1] + end + trail, 2) == ()


def test_sender_prefixed_rich_recipient_pairs_require_both_sender_copies(monkeypatch):
    from hxdecode import extract

    sender = "sender@example.test"
    strings = [
        "Meta Zero", "Meta One", "Meta Two", "Meta Three", "Meta Four",
        sender, "Sender Name", "Meta Seven", "Meta Eight", sender, "Sender Name",
        "first@example.test", "First Name", "second@example.test", "Second Name",
    ]
    prefix = b"\x02\0\0\0<html></html>"

    def payload():
        return prefix + ("\0".join(strings) + "\0").encode("utf-16-le")

    monkeypatch.setattr(extract, "find_rich_time_block", lambda _, data: (len(data),))
    assert len(extract.decode_sender_prefixed_rich_recipient_pairs(0x02B0, payload(), sender, 2)) == 2
    strings[9] = "different@example.test"
    assert extract.decode_sender_prefixed_rich_recipient_pairs(0x02B0, payload(), sender, 2) == ()


def test_large_rich_cc_run_checks_recipient_multiplicities(monkeypatch):
    from hxdecode import extract

    prefix = b"\x02\0\0\0<html></html>"
    separator = bytes(299) + b"\xff" * 115
    first = "one@example.test\0First Name".encode("utf-16-le")
    second = "two@example.test\0Second Name".encode("utf-16-le")
    trailer = b"\0\0\0\0\0\0\x02\0"
    payload = prefix + separator.join((first, second, first)) + trailer
    monkeypatch.setattr(extract, "find_rich_time_block", lambda *_: (len(payload),))
    assert len(extract.decode_large_rich_cc_recipient_run(payload, (2, 1))) == 3
    assert extract.decode_large_rich_cc_recipient_run(payload, (1, 1, 1)) == ()


def test_rich_external_body_recipient_runs_are_bounded_and_distinct(monkeypatch):
    from hxdecode import extract

    monkeypatch.setattr(extract, "find_rich_time_block", lambda *_: (4,))
    def pair(address, name):
        return (address + "\0" + name).encode("utf-16-le")

    separator = b"\x11" * 117 + bytes(299) + b"\x11\x11"
    terminator = b"\0" * 6 + b"\x02\0"
    first = pair("first@example.test", "First") + separator + pair("second@example.test", "Second")
    second = pair("third@example.test", "Third") + separator + pair("fourth@example.test", "Fourth")
    data = b"\x02\0\0\0" + first + terminator + b"\x11" * 64 + second + terminator
    decode = extract.decode_rich_external_body_recipient_runs
    assert tuple(map(len, decode(0x02B0, data, (2, 2)))) == (2, 2)
    assert decode(0x02B0, data[:-1], (2, 2)) == ()
    assert decode(0x02B0, data, (2, 3)) == ()


def test_identifier_subject_requires_the_confirmed_id_at_the_fallback_position():
    from hxdecode.extract import suppress_identifier_subject

    network = "00000000-0000-0000-0000-000000000001"
    strings = ["IPM.Note", "Normal", network, "Other field"]
    assert suppress_identifier_subject(strings, network, network) == ""
    assert suppress_identifier_subject(strings, network, None) == network
    assert suppress_identifier_subject(strings + [network], network, network) == network
    assert suppress_identifier_subject(["IPM.Note", network, "Topic"], network, network) == network


def test_compact_oof_reference_requires_all_eight_words():
    import struct
    from hxdecode.constants import DOTNET_SENTINEL, DOTNET_TICKS_MIN
    from hxdecode.extract import decode_out_of_office_mail_reference

    marker = "IPM.Note.Rules.OofTemplate.Microsoft".encode("utf-16-le")
    clock = DOTNET_SENTINEL + struct.pack("<Q", DOTNET_TICKS_MIN) + DOTNET_SENTINEL
    payload = bytearray((marker.ljust(303, b"\0") + clock).ljust(595, b"\0"))
    for offset in (379, 399, 427, 447, 475, 495, 571, 591):
        struct.pack_into("<I", payload, offset, 1234)
    assert decode_out_of_office_mail_reference(bytes(payload), 0x108F1, 1235) == 1234
    assert decode_out_of_office_mail_reference(bytes(payload), 0x108F1, 1234) is None
    assert decode_out_of_office_mail_reference(bytes(payload[:-1]), 0x108F1, 1235) is None
    assert decode_out_of_office_mail_reference(bytes(payload), 0x02B0, 1235) is None
    payload[591] ^= 1
    assert decode_out_of_office_mail_reference(bytes(payload), 0x108F1, 1235) is None
