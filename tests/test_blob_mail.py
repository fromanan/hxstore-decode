from datetime import datetime, timezone
import gzip
import struct
from types import SimpleNamespace

from hxdecode.blob import BlobDecode
from hxdecode.blob_mail import corroborate_blob_mail, decode_blob_header, select_blob_mail
from hxdecode.constants import DOTNET_SENTINEL


def blob(offset=512, record_id=17, extra=b"", message_class="IPM.Note"):
    data = bytearray(64)
    struct.pack_into("<IIHHI", data, 8, 2, 1234, 6, 0x0570, record_id)
    struct.pack_into("<H", data, 44, 0xBF)
    timestamp = datetime(2026, 10, 1, tzinfo=timezone.utc)
    ticks = (timestamp - datetime(1, 1, 1, tzinfo=timezone.utc)).days * 864_000_000_000
    payload = bytes(data) + f"{message_class}\0<fixture@example.test>\0".encode("utf-16-le")
    payload += DOTNET_SENTINEL + struct.pack("<Q", ticks) + DOTNET_SENTINEL + extra
    return BlobDecode(offset, 32, len(payload), "decoded", payload)


def corroborate(source, accept=True):
    record_id, header = decode_blob_header(source)
    observation = SimpleNamespace(account_id="account", item_id="item")

    def resolve(ids, timestamp):
        assert ids == ["<fixture@example.test>"]
        assert timestamp == datetime(2026, 10, 1, tzinfo=timezone.utc)
        return observation if accept else None

    return corroborate_blob_mail(source, record_id, header, SimpleNamespace(resolve=resolve))


def test_blob_mail_requires_sync_corroboration():
    assert corroborate(blob(), accept=False) is None
    assert corroborate(blob()).record_id == 17
    assert decode_blob_header(BlobDecode(512, 12, 64, "invalid_lz4")) is None


def test_selection_avoids_existing_messages_and_conflicting_copies():
    first = corroborate(blob())
    other = corroborate(blob(offset=1024))
    assert list(select_blob_mail([other, first], set(), set())) == [first]
    assert list(select_blob_mail([first], {17}, set())) == []
    assert list(select_blob_mail([first], set(), {first.message_id})) == []
    resolved = {first.blob.offset}
    assert list(select_blob_mail([first], set(), {first.message_id}, resolved_slot_mentions=resolved)) == [first]
    assert list(select_blob_mail([first], {17}, {first.message_id}, resolved_slot_mentions=resolved)) == []
    conflict = corroborate(blob(offset=1536, extra=b"conflicting"))
    assert list(select_blob_mail([first, conflict], set(), set())) == []



def test_typed_meeting_blob_requires_the_same_sync_identity_checks():
    meeting = blob(message_class="IPM.Schedule.Meeting.Request")
    assert corroborate(meeting, accept=False) is None
    assert corroborate(meeting).message_id == "<fixture@example.test>"
    assert corroborate(blob(message_class="IPM.Appointment")) is None


def test_rich_blob_recipient_evidence_requires_exact_sync_identity(tmp_path):
    from hxdecode.blob_mail import corroborate_blob_recipients, corroborate_slot_recipients
    from hxdecode.sync_folders import ObservedRecipient, SyncFolderIndex

    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    delta = when - datetime(1, 1, 1, tzinfo=timezone.utc)
    ticks = (delta.days * 86400 + delta.seconds) * 10_000_000
    payload = b"\x02\0\0\0<html>Fixture</html>"
    payload += "first@example.test\0First Person".encode("utf-16-le")
    payload += DOTNET_SENTINEL + struct.pack("<Q", ticks) + DOTNET_SENTINEL
    payload += "<fixture@example.test>".encode("utf-16-le")
    source = BlobDecode(512, 32, len(payload), "decoded", payload)
    assert corroborate_blob_recipients(source, SyncFolderIndex(tmp_path)) is None

    osa = tmp_path / "Osa"
    osa.mkdir()
    def write_log(operation, sequence, payload):
        path = osa / f"sync.{operation}.{sequence}.res.xmlgz"
        with gzip.open(path, "wt") as out:
            out.write(f"<response><AccountId>account</AccountId><LogTime>2026-10-02T03:04:05Z</LogTime>{payload}</response>")

    def message(item):
        return (
            f"<MessageHeader><ImmId>{item}</ImmId><InternetMessageId>&lt;fixture@example.test&gt;</InternetMessageId>"
            "<ViewId><ImmId>folder-1</ImmId></ViewId><DisplayTime>2026-10-01T03:04:05Z</DisplayTime></MessageHeader>"
        )

    write_log("GetFolder", 1, "<View><ImmId>folder-1</ImmId><DisplayName>Inbox</DisplayName></View>")
    recipient = "<To><EmailAddress>pii:0123456789abcdef</EmailAddress></To>"
    write_log("GetMessage", 2, (
        f"<FlattenedMessage>{message('item-1')}<MessageData><ImmId>item-1</ImmId>"
        f"{recipient}</MessageData></FlattenedMessage>"
    ))
    evidence = corroborate_blob_recipients(source, SyncFolderIndex(tmp_path))
    assert evidence is not None
    assert evidence.recipients == (ObservedRecipient("to", "First Person", "first@example.test"),)
    assert corroborate_slot_recipients(512, 0x02B0, payload, SyncFolderIndex(tmp_path)) == evidence
    assert corroborate_slot_recipients(512, 0x0190, payload, SyncFolderIndex(tmp_path)) is None
    assert (evidence.item_id, evidence.expected_count, evidence.identity_match_kind) == (
        "item-1", 1, "display_time",
    )

    write_log("GetMessage", 3, message("item-2"))
    assert corroborate_blob_recipients(source, SyncFolderIndex(tmp_path)) is None

def test_alternate_mixed_header_times_require_sync_match():
    from datetime import timedelta

    from hxdecode.blob_mail import corroborate_mixed_header_rich_times

    source = blob()
    anchor = source.payload.find(DOTNET_SENTINEL)
    data = bytearray(source.payload.ljust(anchor + 560, b"\0"))
    ticks = struct.unpack_from("<Q", data, anchor + 8)[0]
    struct.pack_into("<Q", data, anchor + 448, ticks - 10_000_000)
    struct.pack_into("<Q", data, anchor + 552, ticks)
    when = datetime(2026, 10, 1, tzinfo=timezone.utc)
    observed = object()
    ids = ["<fixture@example.test>"]

    def resolve(candidates, sent, received, display):
        assert candidates == ids
        assert (sent, received, display) == (when - timedelta(seconds=1), when, when)
        return observed

    matched = corroborate_mixed_header_rich_times(
        17, bytes(data), ids, SimpleNamespace(resolve_with_message_times=resolve),
    )
    assert matched[0] is observed
    assert corroborate_mixed_header_rich_times(
        17, bytes(data), ids, SimpleNamespace(resolve_with_message_times=lambda *_: None),
    ) is None



def test_rich_meeting_slot_requires_a_supported_format_and_complete_body():
    from hxdecode.blob_mail import is_rich_meeting_slot

    strings = ["IPM.Schedule.Meeting.Request"]
    body = b"\x02\0\0\0<html><body>Meeting fixture</body></html>"
    assert is_rich_meeting_slot(0x04B0, body, strings)
    for record_format in (0x05B0, 0x507F1, 0x50FF1, 0x510F4):
        assert is_rich_meeting_slot(record_format, body, strings)
    assert not is_rich_meeting_slot(0x04B0, body[:-7], strings)
    assert not is_rich_meeting_slot(0x02B0, body, strings)
    assert not is_rich_meeting_slot(0x04B0, body, strings + ["IPM.Note"])


def test_mixed_meeting_preview_requires_the_sender_and_message_id_at_observed_positions(monkeypatch):
    from types import SimpleNamespace
    from hxdecode import blob_mail

    marker = "IPM.Schedule.Meeting.Request"
    preview = "Fixture preview long enough to represent the locally stored meeting excerpt."
    strings = ["fixture@example.test", "Name", "Unverified label", marker, preview, "<msg@example.test>"]
    monkeypatch.setattr(blob_mail, "decode_mixed_header", lambda *_: SimpleNamespace(object_name="message_header"))
    monkeypatch.setattr(blob_mail, "extract_utf16le_strings", lambda _: strings)
    evidence = blob_mail.decode_local_mixed_meeting_preview(123, b"fixture")
    assert evidence == blob_mail.LocalMeetingPreview("<msg@example.test>", "fixture@example.test", preview)
    strings.append("ambiguous@example.test")
    assert blob_mail.decode_local_mixed_meeting_preview(123, b"fixture") is None
    strings.pop()
    strings[4], strings[5] = strings[5], strings[4]
    assert blob_mail.decode_local_mixed_meeting_preview(123, b"fixture") is None


def test_prefix_five_meeting_body_requires_matching_repeated_record_id(monkeypatch):
    from datetime import datetime, timezone
    from types import SimpleNamespace
    from hxdecode import blob_mail

    when = datetime(2026, 12, 5, tzinfo=timezone.utc)
    marker = "IPM.Schedule.Meeting.Request"
    strings = ["sender@example.test", marker, "<fixture@example.test>"] + ["padding"] * 16
    strings[12] = "Sender Name"
    strings[14:19] = ["sender@example.test", "Label", "sender@example.test", "Sender Name", "Label"]
    monkeypatch.setattr(blob_mail, "extract_utf16le_strings", lambda _: strings)
    monkeypatch.setattr(blob_mail, "decode_rich_message_times", lambda *_: SimpleNamespace(sent_at=when, received_at=when))
    monkeypatch.setattr(blob_mail, "extract_dotnet_timestamp", lambda _: when)
    monkeypatch.setattr(blob_mail, "decode_rich_message_folder_reference", lambda *_: (12, 34, 100))
    payload = bytearray(111)
    payload[:4] = b"\x05\0\0\0"
    payload[14] = 1
    for offset in (39, 59, 67, 87, 107):
        payload[offset:offset+4] = (123).to_bytes(4, "little")
    payload.extend(b"<html><body>fixture</body></html>")
    decoded = blob_mail.decode_prefix_five_meeting_body(payload, 123)
    assert decoded and (decoded.account_root_id, decoded.folder_id) == (12, 34)
    assert decoded.sender_witness == blob_mail.MeetingSenderWitness("sender@example.test", "Sender Name", "Label")
    strings[18] = "Conflicting label"
    assert blob_mail.decode_prefix_five_meeting_body(payload, 123).sender_witness is None
    assert blob_mail.decode_prefix_five_meeting_body(payload, 456) is None
    payload[14] = 0
    assert blob_mail.decode_prefix_five_meeting_body(payload, 123) is None
    assert blob_mail.decode_prefix_five_meeting_body(payload, 123, slot_format=0x05B0) is not None
    assert blob_mail.decode_prefix_five_meeting_body(payload, 123, slot_format=0x50FF1) is not None
    assert blob_mail.decode_prefix_five_meeting_body(payload, 123, slot_format=0x02B0) is None
    assert blob_mail.decode_prefix_five_meeting_body(payload, 456, slot_format=0x05B0) is None
    payload[14] = 1
    payload.extend(b"<html>conflicting copy</html>")
    assert blob_mail.decode_prefix_five_meeting_body(payload, 123) is None


def test_alternate_meeting_sender_requires_repeated_envelope():
    from hxdecode import blob_mail

    sender, name, label = "fixture@example.test", "Fixture Sender", "Fixture label"
    marker = "IPM.Schedule.Meeting.Request"
    section = [marker, "one", "two", "three", "four"]
    strings = (["prefix", label, sender] + section * 2
               + ["prefix", name, "padding", sender, "recipient@example.test", label, "padding", sender, name])
    assert blob_mail._alternate_meeting_sender(strings, 3) == blob_mail.MeetingSenderWitness(sender, name, label)
    ambiguous = strings + [label, "padding", sender, name]
    assert blob_mail._alternate_meeting_sender(ambiguous, 3) is None
    strings[-4] = "Conflicting label"
    assert blob_mail._alternate_meeting_sender(strings, 3) is None
    payload = ("\0".join(strings) + "\0").encode("utf-16-le")
    assert blob_mail._alternate_meeting_sender(strings, 3, payload=payload) == (
        blob_mail.MeetingSenderWitness(sender, name, label)
    )
    assert blob_mail._alternate_meeting_sender(strings, 3, payload=payload + payload) is None


def test_meeting_sender_after_class_requires_matching_name_and_label():
    from hxdecode import blob_mail

    sender, name, label = "fixture@example.test", "Fixture Sender", "Fixture label"
    section = ["IPM.Schedule.Meeting.Request", "one", "two", "three", "four"]
    strings = section * 2 + ["prefix", name, sender, "prefix", label, "padding", sender,
                             "recipient@example.test", name, "padding", sender, label]
    assert blob_mail._meeting_sender_after_class(strings, 0) == blob_mail.MeetingSenderWitness(sender, name, label)
    strings[-4] = "Conflicting name"
    assert blob_mail._meeting_sender_after_class(strings, 0) == blob_mail.MeetingSenderWitness(sender, "", label)
    strings[-1] = "Conflicting label"
    assert blob_mail._meeting_sender_after_class(strings, 0) is None


def test_mixed_meeting_preview_keeps_a_repeated_sender_witness(monkeypatch):
    from types import SimpleNamespace
    from hxdecode import blob_mail

    sender = "fixture@example.test"
    strings = ["Label", sender, "Sender Name", "Label", "IPM.Schedule.Meeting.Request",
               "A locally stored excerpt long enough to represent the meeting preview.", "<fixture@example.test>"]
    monkeypatch.setattr(blob_mail, "decode_mixed_header", lambda *_: SimpleNamespace(object_name="message_header"))
    monkeypatch.setattr(blob_mail, "extract_utf16le_strings", lambda _: strings)
    assert blob_mail.decode_local_mixed_meeting_preview(1, b"fixture").sender_witness == (
        blob_mail.MeetingSenderWitness(sender, "Sender Name", "Label")
    )
    strings[0] = "Conflicting label"
    assert blob_mail.decode_local_mixed_meeting_preview(1, b"fixture").sender_witness is None
