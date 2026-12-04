from datetime import datetime, timezone
import struct

from hxdecode.blob import BlobDecode
from hxdecode.blob_body import BlobBodyIndex
from hxdecode.constants import DOTNET_SENTINEL


WHEN = datetime(2026, 10, 1, tzinfo=timezone.utc)
MSG_ID = "<fixture@example.test>"


def blob(offset=512, text="Body", ids=MSG_ID, marker="IPM.Note"):
    ticks = (WHEN - datetime(1, 1, 1, tzinfo=timezone.utc)).days * 864_000_000_000
    strings = f"{marker}\0{ids}\0".encode("utf-16-le")
    payload = struct.pack("<I", 2) + strings + DOTNET_SENTINEL + struct.pack("<Q", ticks) + DOTNET_SENTINEL
    payload += f"<html><body>{text}</body></html>".encode()
    return BlobDecode(offset, 20, len(payload), "decoded", payload)


def test_resolves_exact_message_and_time_with_deterministic_duplicate():
    index = BlobBodyIndex()
    index.add(blob(1024))
    index.add(blob(512))
    assert index.resolve(MSG_ID, WHEN).offset == 512
    assert index.resolve(MSG_ID, WHEN.replace(day=2)) is None
    assert index.resolve("<other@example.test>", WHEN) is None


def test_rejects_conflicting_bodies_and_ambiguous_blob_ids():
    index = BlobBodyIndex()
    index.add(blob(ids=MSG_ID + "\0<second@example.test>"))
    index.add(blob(marker="Not a mail marker"))
    assert index.resolve(MSG_ID, WHEN) is None
    index.add(blob())
    index.add(blob(1024, "Conflicting"))
    index.add(blob())
    assert index.resolve(MSG_ID, WHEN) is None
