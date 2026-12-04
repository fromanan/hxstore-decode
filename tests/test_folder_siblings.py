from dataclasses import replace

from hxdecode.folder_siblings import FiledMessage, FolderSiblingIndex


MESSAGE = FiledMessage(
    512, "account", "<fixture@example.test>", "2026-12-01T12:00:00+00:00",
    9, 17, "sender@example.test", "Fixture subject",
)


def test_matches_confirmed_id_and_exact_timestamp():
    index = FolderSiblingIndex([replace(MESSAGE, source_offset=1024), MESSAGE])
    assert index.resolve([MESSAGE.internet_message_id], MESSAGE.display_time, None, None) == MESSAGE
    assert index.resolve([MESSAGE.internet_message_id], "2026-12-01T12:00:01+00:00", None, None) is None


def test_quoted_id_candidates_need_match_and_no_competing_identity():
    ids = [MESSAGE.internet_message_id, "<other@example.test>"]
    index = FolderSiblingIndex([MESSAGE])
    assert index.resolve(ids, MESSAGE.display_time, None, None) is None
    assert index.resolve(ids, MESSAGE.display_time, MESSAGE.sender_address, None) == MESSAGE
    # A competing folder cannot be discarded just because its sender differs.
    conflict = replace(MESSAGE, folder_id=18, sender_address="other@example.test")
    index = FolderSiblingIndex([MESSAGE, conflict])
    assert index.resolve(ids, MESSAGE.display_time, MESSAGE.sender_address, None) is None
