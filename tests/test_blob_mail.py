from datetime import datetime, timezone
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
    conflict = corroborate(blob(offset=1536, extra=b"conflicting"))
    assert list(select_blob_mail([first, conflict], set(), set())) == []



def test_typed_meeting_blob_requires_the_same_sync_identity_checks():
    meeting = blob(message_class="IPM.Schedule.Meeting.Request")
    assert corroborate(meeting, accept=False) is None
    assert corroborate(meeting).message_id == "<fixture@example.test>"
    assert corroborate(blob(message_class="IPM.Appointment")) is None
