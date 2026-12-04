from datetime import datetime, timezone
import gzip
from xml.sax.saxutils import escape

from hxdecode.sync_folders import SyncFolderIndex


def write_log(root, op, sequence, content, time="2026-10-02T03:04:05Z"):
    (root / "Osa").mkdir(exist_ok=True)
    path = root / "Osa" / f"sync.{op}.{sequence}.res.xmlgz"
    with gzip.open(path, "wt") as out:
        out.write(f"<response><AccountId>account</AccountId><LogTime>{time}</LogTime>{content}</response>")


def folder():
    return "<View><ImmId>folder-1</ImmId><DisplayName>Inbox</DisplayName></View>"


def message(item, view="folder-1", display="2026-10-01T03:04:05.000Z"):
    mid = escape("<fixture@example.test>")
    return (
        f"<MessageHeader><ImmId>{item}</ImmId><InternetMessageId>{mid}</InternetMessageId>"
        f"<ViewId><ImmId>{view}</ImmId></ViewId><DisplayTime>{display}</DisplayTime></MessageHeader>"
    )


def test_folder_requires_unique_item_and_exact_display_timestamp(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    write_log(tmp_path, "GetMessage", 2, message("item-1"))
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    mid = ["<fixture@example.test>"]
    index = SyncFolderIndex(tmp_path)
    assert index.resolve(mid, when).folder_name == "Inbox"
    assert index.resolve(mid, when.replace(hour=4)) is None
    assert index.resolve(mid + ["<ambiguous@example.test>"], when) is None
    write_log(tmp_path, "GetMessageHeaderById", 3, message("item-2", "unknown-folder"))
    assert SyncFolderIndex(tmp_path).resolve(mid, when) is None


def test_newer_unresolved_folder_does_not_reuse_old_folder(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    write_log(tmp_path, "GetMessage", 2, message("item-1"))
    write_log(tmp_path, "GetMessage", 3, message("item-1", "unknown-folder"), "2026-10-03T03:04:05Z")
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    assert SyncFolderIndex(tmp_path).resolve(["<fixture@example.test>"], when) is None
