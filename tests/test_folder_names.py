from types import SimpleNamespace

from hxdecode.folder_names import FolderNameIndex


IDENTIFIER = bytes(range(89))
MARKER = bytes.fromhex("320e990e210e510e910101010100")


def folder(account="account"):
    return SimpleNamespace(account_id=account, folder_id=IDENTIFIER.hex())


def entry(label, identifier=IDENTIFIER):
    return identifier + b"\0" * 4 + MARKER + label.encode("utf-16-le") + b"\0\0"


def test_recovers_consistent_unicode_name_for_exact_folder_id():
    index = FolderNameIndex([folder()])
    index.add(entry("Project café"), 512)
    index.add(entry("Project café"), 512)
    assert index.resolve("account", folder().folder_id) is None
    index.add(entry("Project café"), 1024)
    assert index.resolve("account", folder().folder_id) == ("Project café", 2)
    assert index.resolve("other-account", folder().folder_id) is None


def test_rejects_competing_names_and_unverified_id_layout():
    index = FolderNameIndex([folder()])
    index.add(entry("First", bytes([255]) * 89), 512)
    index.add(IDENTIFIER + "First".encode("utf-16-le") + b"\0\0", 1024)
    assert index.resolve("account", folder().folder_id) is None
    index.add(entry("First"), 512)
    index.add(entry("Second"), 1024)
    index.add(entry("Second"), 1536)
    assert index.resolve("account", folder().folder_id) is None


def test_rejects_folder_id_shared_by_multiple_accounts():
    index = FolderNameIndex([folder(), folder("other-account")])
    for offset in (512, 1024):
        index.add(entry("First"), offset)
    assert index.resolve("account", folder().folder_id) is None


def test_folder_name_coverage_counts_physical_sources_not_repeated_labels():
    index = FolderNameIndex([folder()])
    index.add(IDENTIFIER, 256)
    index.add(entry("First") + entry("First"), 512)
    index.add(entry("Second"), 1024)
    [coverage] = list(index.coverage())
    assert (coverage.exact_id_payloads, coverage.tagged_name_payloads, coverage.distinct_tagged_names) == (3, 2, 2)
    assert index.resolve("account", folder().folder_id) is None


def test_folder_name_does_not_cross_an_adjacent_folder_id():
    adjacent_id = entry("Neighbor", identifier=b"").ljust(89, b"\xff")
    adjacent = SimpleNamespace(account_id="account", folder_id=adjacent_id.hex())
    index = FolderNameIndex([folder(), adjacent])
    for offset in (512, 1024):
        index.add(IDENTIFIER + adjacent_id, offset)
    assert index.resolve("account", folder().folder_id) is None
    assert all(row.tagged_name_payloads == 0 for row in index.coverage())
