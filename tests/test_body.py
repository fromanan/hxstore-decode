import gzip
import struct
from types import SimpleNamespace

from hxdecode import body
from hxdecode.files import resolve_profile_file


def fake_store(monkeypatch, root, records):
    def records_with_offsets():
        for offset, (kind, identifier, data) in enumerate(records, 1):
            yield SimpleNamespace(raw_data=bytes(8) + struct.pack("<I", kind),
                                  decoded=(identifier, data, "declared_length"),
                                  slot_header=SimpleNamespace(file_offset=offset * 4096))

    monkeypatch.setattr(body, "decode_store_record", lambda _, entry: entry.decoded)
    return SimpleNamespace(path=root / "HxStore.hxd", iter_data_records=records_with_offsets)


def utf16_strings(*values):
    return b"\0\0".join(value.encode("utf-16le") for value in values) + b"\0\0"


def test_unique_closed_html_requires_agreement_between_blocks():
    html = b'<HTML lang="en"><body>fixture</body></HTML>'
    different = b"<html><body>other</body></html>"
    assert body.extract_unique_closed_html(b"prefix" + html) == html.decode()
    assert body.extract_unique_closed_html(html + b"\0metadata" + html) == html.decode()
    assert body.extract_unique_closed_html(html + different) is None
    assert body.extract_unique_closed_html(html + b"<html>partial") is None
    assert body.extract_unique_closed_html(b"<html>" + html) is None
    assert body.extract_unique_closed_html(b"plain text") is None


def test_recovers_inline_html_in_mail_header_records(tmp_path, monkeypatch):
    data = utf16_strings("IPM.Note") + b"<HtMl><p>Fixture</p></hTmL>binary trailer"
    store = fake_store(monkeypatch, tmp_path, [(0x10013, 22, data)])
    result = body.BodyIndex(store).get_body(22)
    assert (result.source, result.html, result.text) == ("inline", "<HtMl><p>Fixture</p></hTmL>", "Fixture")


def test_resolves_account_specific_efm_file_after_corrupt_candidate(tmp_path, monkeypatch):
    reference = "~/Files/S0/6/EFMData/"
    directory = tmp_path / reference[2:]
    directory.mkdir(parents=True)
    (directory / "1.dat").write_bytes(b"bad gzip")
    (directory / "2.dat").write_bytes(gzip.compress(b"<html><b>Fixture</b></html>"))
    store = fake_store(monkeypatch, tmp_path, [(0x10013, 23, utf16_strings(
        "IPM.Note", reference + "1.dat", reference + "2.dat"
    ))])
    result = body.BodyIndex(store).get_body(23)
    assert (result.source, result.text) == ("efmdata", "Fixture")
    assert result.source_file == "Files/S0/6/EFMData/2.dat"


def test_path_resolver_rejects_traversal_and_symlinks(tmp_path):
    directory = tmp_path / "Files" / "EFMData"
    directory.mkdir(parents=True)
    outside = tmp_path / "outside.dat"
    outside.touch()
    (directory / "link.dat").symlink_to(outside)
    assert resolve_profile_file(tmp_path, "~/Files/EFMData/../../outside.dat", "EFMData") is None
    assert resolve_profile_file(tmp_path, "~/Files/EFMData/link.dat", "EFMData") is None
    assert resolve_profile_file(tmp_path, "~/Files/EFMData/missing.dat", "EFMData") == directory / "missing.dat"


def test_ambiguous_sibling_bodies_fall_back_to_preview(tmp_path, monkeypatch):
    ids = ("IPM.Note", "<shared@example.invalid>")
    store = fake_store(monkeypatch, tmp_path, [
        (0x10013, 23, utf16_strings(*ids, "Fixture preview")),
        (0x03B0, 24, utf16_strings(*ids) + b"<html>First candidate</html>"),
        (0x03B0, 25, utf16_strings(*ids) + b"<html>Second candidate</html>"),
    ])
    result = body.BodyIndex(store).get_body(23)
    assert (result.source, result.text) == ("preview", "Fixture preview")


def test_duplicate_record_id_does_not_return_unrelated_body(tmp_path, monkeypatch):
    store = fake_store(monkeypatch, tmp_path, [
        (0x10013, 23, utf16_strings("IPM.Note") + b"<html>First candidate</html>"),
        (0x10013, 23, utf16_strings("IPM.Note") + b"<html>Second candidate</html>"),
    ])
    assert body.BodyIndex(store).get_body(23) is None


def test_unique_sibling_retains_provenance(tmp_path, monkeypatch):
    ids = ("IPM.Note", "<shared@example.invalid>")
    store = fake_store(monkeypatch, tmp_path, [
        (0x10013, 23, utf16_strings(*ids, "Fixture preview")),
        (0x03B0, 24, utf16_strings(*ids) + b"<html>Fixture body</html>"),
    ])
    result = body.BodyIndex(store).get_body(23)
    assert (result.record_id, result.source, result.text) == (24, "sibling", "Fixture body")
    assert result.source_offset == 8192


def test_identical_html_from_distinct_siblings_has_no_unique_slot(tmp_path, monkeypatch):
    ids = ("IPM.Note", "<shared@example.invalid>")
    rendered = utf16_strings(*ids) + b"<html>Fixture body</html>"
    store = fake_store(monkeypatch, tmp_path, [
        (0x10013, 23, utf16_strings(*ids, "Fixture preview")),
        (0x03B0, 24, rendered),
        (0x03B0, 25, rendered),
    ])
    result = body.BodyIndex(store).get_body(23)
    assert result.text == "Fixture body"
    assert result.source_offset is None


def test_html_closing_tag_does_not_treat_a_partial_body_as_closed():
    from hxdecode.body import has_closed_html

    assert has_closed_html("<html><body>fixture</body></HTML>\n")
    assert not has_closed_html("<html><body>fixture</body>")
    assert not has_closed_html("<html><body>fixture</body>&lt;/html&gt;")


def test_conflicting_external_bodies_are_not_selected_by_path_order(tmp_path, monkeypatch):
    directory = tmp_path / "Files/S0/6/EFMData"
    directory.mkdir(parents=True)
    (directory / "1.dat").write_bytes(gzip.compress(b"<html><p>First</p></html>"))
    (directory / "2.dat").write_bytes(gzip.compress(b"<html><p>Second</p></html>"))
    store = fake_store(monkeypatch, tmp_path, [(0x10013, 23, utf16_strings(
        "IPM.Note", "~/Files/S0/6/EFMData/1.dat", "~/Files/S0/6/EFMData/2.dat"
    ))])
    result = body.BodyIndex(store).get_body(23)
    assert result is None or result.source == "preview"


def test_body_hash_offset_requires_supported_format_and_unique_match():
    data = bytearray(2449)
    key = "-1234567"
    value = int(key).to_bytes(4, "little", signed=True)
    data[2441:2449] = value * 2
    assert body.corroborate_body_hash_offset(0x02B0, data, key) == 2441
    assert body.corroborate_body_hash_offset(0x02B1, data, key) is None
    assert body.corroborate_body_hash_offset(0x02B0, data[:-1], key) is None
    assert body.corroborate_body_hash_offset(0x02B0, data, "2147483648") is None
    data[1671:1679] = value * 2
    assert body.corroborate_body_hash_offset(0x02B0, data, key) is None


def test_single_secondary_hash_requires_matching_network_id():
    payload = bytearray(2449)
    payload[2445:2449] = (-417831).to_bytes(4, "little", signed=True)
    assert body.corroborate_body_hash_offset(0x02B0, payload, "-417831") is None
    assert body.corroborate_body_hash_offset(0x02B0, payload, "-417831", network_id_matches=True) == 2445


def test_meeting_blob_hash_requires_repeated_words_and_exact_network_identity():
    payload = bytearray(2460)
    struct.pack_into("<I", payload, 0, 4)
    struct.pack_into("<ii", payload, 2350, -42, -42)
    assert body.corroborate_body_hash_offset(0x02B0, payload, "-42", meeting_blob=True) is None
    assert body.corroborate_body_hash_offset(0x02B0, payload, "-42", network_id_matches=True) is None
    assert body.corroborate_body_hash_offset(
        0x02B0, payload, "-42", network_id_matches=True, meeting_blob=True,
    ) == 2350
    struct.pack_into("<ii", payload, 1671, -42, -42)
    assert body.corroborate_body_hash_offset(
        0x02B0, payload, "-42", network_id_matches=True, meeting_blob=True,
    ) is None


def test_exact_message_times_only_corroborate_secondary_hash_for_prefix_two():
    payload = bytearray(2460)
    struct.pack_into("<I", payload, 0, 2)
    struct.pack_into("<i", payload, 1675, 42)
    struct.pack_into("<i", payload, 2445, 42)
    assert body.corroborate_body_hash_offset(0x02B0, payload, "42") is None
    assert body.corroborate_body_hash_offset(0x02B0, payload, "42", exact_message_times=True) == 1675
    struct.pack_into("<I", payload, 0, 3)
    assert body.corroborate_body_hash_offset(0x02B0, payload, "42", exact_message_times=True) is None


def test_meeting_preview_hash_at_2344_requires_network_and_meeting_layout():
    payload = bytearray(2460)
    struct.pack_into("<I", payload, 0, 4)
    struct.pack_into("<ii", payload, 2344, -42, -42)
    assert list(body.iter_repeated_body_hash_fields(payload)) == []
    assert list(body.iter_repeated_body_hash_fields(payload, meeting_blob=True)) == [(2344, -42)]
    assert body.corroborate_body_hash_offset(0x02B0, payload, "-42", meeting_blob=True) is None
    assert body.corroborate_body_hash_offset(
        0x02B0, payload, "-42", meeting_blob=True, network_id_matches=True,
    ) == 2344


def test_extracts_explicit_inline_image_content_ids_without_resolving_urls():
    html = """
    <IMG SRC="CiD:part%40fixture.test">
    <img src=cid:part@fixture.test>
    <img src="cid:%3Csecond%40fixture.test%3E"/>
    <img src="cid:bad%0Avalue">
    <img src="https://fixture.test/image.png">
    <a href="cid:link@fixture.test">Link</a>
    """
    assert body.extract_inline_image_content_ids(html) == {"part@fixture.test", "second@fixture.test"}


def test_extracts_complete_quoted_headers_without_inferring_a_timestamp():
    text = (
        "Reply text\n\nFrom: Sender <sender@example.test>\nSent: Tuesday, May 5, 2026 2:04 PM\n"
        "To: Recipient\nCc: Copy\nSubject: Fixture subject\n\nOriginal text\n"
        "From: Other\nSent: Yesterday\nSubject: Missing recipient"
    )
    assert list(body.iter_quoted_message_headers(text)) == [
        body.QuotedMessageHeader("Sender <sender@example.test>", "Tuesday, May 5, 2026 2:04 PM",
                                 "Recipient", "Fixture subject", cc="Copy")
    ]


def test_efm_body_references_inventory_keeps_missing_contained_paths(tmp_path):
    candidate = "~/Files/S0/23/EFMData/fixture.dat"
    wrong_section = "~/Files/S0/23/Attachments/fixture.dat"
    traversal = "~/Files/S0/23/EFMData/../../other.dat"
    payload = utf16_strings(candidate, candidate, wrong_section, traversal)
    assert list(body.iter_efm_body_references(tmp_path, payload)) == [tmp_path / candidate[2:]]
    assert list(body.iter_efm_body_reference_locations(tmp_path, payload)) == [
        (tmp_path / candidate[2:], 0, len(candidate.encode("utf-16-le")))
    ]


def test_batch_preview_requires_repeated_subject_and_framed_sender():
    mid = "<fixture@example.test>"
    envelope = "\0".join(("IPM.Note", mid, "Preview text", "Subject", "Subject")).encode("utf-16-le")
    sender = utf16_strings("sender@example.test", "Sender")
    payload = envelope + bytes(1740) + sender
    expected = body.BatchMailPreview(0, mid, "Preview text", "Subject", "sender@example.test", "Sender")
    assert list(body.iter_batch_mail_previews(0x106F0, payload)) == [expected]
    assert [row.offset for row in body.iter_batch_mail_previews(0x106F0, payload * 2)] == [0, len(payload)]
    assert list(body.iter_batch_mail_previews(0x106F0, envelope + bytes(1742) + sender)) == []
    assert list(body.iter_batch_mail_previews(0x02B0, payload)) == []


def test_batch_preview_timestamps_require_bracketing_and_repeated_value():
    from datetime import datetime, timezone
    from hxdecode.extract import DOTNET_SENTINEL

    envelope = utf16_strings("IPM.Note", "<fixture@example.test>", "Preview", "Subject", "Subject")[:-2]
    sender = utf16_strings("sender@example.test", "Sender")
    padding = bytearray(1740)
    anchor = 319
    display = datetime(2026, 12, 4, 13, 10, tzinfo=timezone.utc)
    earlier = display.replace(minute=9)
    epoch = datetime(1, 1, 1, tzinfo=timezone.utc)

    def ticks(time):
        elapsed = time - epoch
        return (elapsed.days * 86400 + elapsed.seconds) * 10000000

    padding[anchor:anchor + 8] = DOTNET_SENTINEL
    padding[anchor + 16:anchor + 24] = DOTNET_SENTINEL
    for offset, time in ((8, display), (96, display), (448, earlier), (552, display)):
        struct.pack_into("<Q", padding, anchor + offset, ticks(time))
    preview, = body.iter_batch_mail_previews(0x106F0, envelope + padding + sender)
    assert preview.bracketed_time_offset == len(envelope) + anchor + 8
    assert (preview.bracketed_at, preview.earlier_at, preview.adjacent_at) == (display, earlier, display)

    struct.pack_into("<Q", padding, anchor + 552, ticks(earlier))
    preview, = body.iter_batch_mail_previews(0x106F0, envelope + padding + sender)
    assert preview.bracketed_at is None and preview.earlier_at is None


def test_sync_body_fragment_offsets_use_utf16_and_open_end():
    from hxdecode.body import OPEN_BODY_FRAGMENT_END, resolve_body_fragment_bounds

    first = "<p>😀</p>"
    html = first + "<p>x</p>"
    offset = len(first.encode("utf-16-le")) // 2
    assert resolve_body_fragment_bounds(html, [(offset, OPEN_BODY_FRAGMENT_END)]) == ((len(first), len(html)),)
    assert resolve_body_fragment_bounds(html, [(4, OPEN_BODY_FRAGMENT_END)]) is None
    assert resolve_body_fragment_bounds(html, [(0, OPEN_BODY_FRAGMENT_END), (offset, offset)]) is None


def test_subject_placeholder_is_not_body_preview_in_compact_slot_formats():
    from hxdecode.body import extract_body_preview

    strings = ["IPM.Note", "Example subject", "Example subject", "sender@example.test"]
    assert extract_body_preview(strings, 0x104F5) == ""
    assert extract_body_preview(strings, 0x104FD) == ""
    assert extract_body_preview(strings, 0x108F1) == ""
    assert extract_body_preview(strings, 0x10013) == "Example subject"


def test_compact_folder_time_entry_requires_repeated_clock_and_folder_root():
    import struct

    from hxdecode.body import iter_compact_folder_time_entries
    from hxdecode.extract import DOTNET_SENTINEL, decode_datetime_ticks

    payload = bytearray(800)
    payload[0] = 1
    marker, ticks, root, folder = 64, 638400000000000000, 101, 201
    anchor = marker + 247
    tag = "IPM.Note".encode("utf-16-le")
    payload[marker:marker + len(tag)] = tag
    for at in (anchor, anchor + 16):
        payload[at:at + 8] = DOTNET_SENTINEL
    for at in (anchor + 8, anchor + 456):
        struct.pack_into("<Q", payload, at, ticks)
    for at in (anchor - 24, anchor - 8):
        struct.pack_into("<I", payload, at, root)
    struct.pack_into("<IIII", payload, anchor + 316, folder, 0, 2, root)
    for offsets, value in (((211, 231, 611, 639), 301), ((323, 343, 371, 391, 419, 439, 515, 535), 401)):
        for offset in offsets:
            struct.pack_into("<I", payload, marker + offset, value)
    assert list(iter_compact_folder_time_entries(0x108F1, payload)) == [
        (marker, decode_datetime_ticks(ticks), root, folder, 301, 401)
    ]
    leading = bytearray(payload)
    leading[marker:marker + len(tag)] = bytes(len(tag))
    leading[:16] = bytes.fromhex("01000000f001f5010000000000003700")
    assert list(iter_compact_folder_time_entries(0x108F1, leading, record_id=501)) == [
        (0, decode_datetime_ticks(ticks), root, folder, 301, 401)
    ]
    assert list(iter_compact_folder_time_entries(0x108F1, leading, record_id=502)) == []
    payload[marker + 639] = 0
    assert list(iter_compact_folder_time_entries(0x108F1, payload)) == [
        (marker, decode_datetime_ticks(ticks), root, folder, None, 401)
    ]
    payload[anchor - 8] = 0
    assert list(iter_compact_folder_time_entries(0x108F1, payload)) == []


def test_referenced_slot_body_requires_exact_identity_and_unique_html(tmp_path, monkeypatch):
    mid = "<fixture@example.test>"
    payload = utf16_strings("IPM.Note", mid) + b"<html><p>Fixture</p></html>"
    store = fake_store(monkeypatch, tmp_path, [(0x02B0, 42, payload)])
    index = body.BodyIndex(store)
    result = index.get_referenced_slot_body(42, mid)
    assert (result.record_id, result.source_offset, result.text) == (42, 4096, "Fixture")
    assert index.get_referenced_slot_body(42, "<unrelated@example.test>") is None

    conflicting = payload + b"<html><p>Different</p></html>"
    store = fake_store(monkeypatch, tmp_path, [(0x02B0, 42, conflicting)])
    assert body.BodyIndex(store).get_referenced_slot_body(42, mid) is None


def test_meeting_blob_early_hash_requires_both_words_and_network_identity():
    payload = bytearray(1695)
    payload[:4] = b"\x04\x00\x00\x00"
    struct.pack_into("<ii", payload, 1687, -42, -42)
    assert body.corroborate_body_hash_offset(0x02B0, payload, "-42", meeting_blob=True) is None
    assert body.corroborate_body_hash_offset(
        0x02B0, payload, "-42", meeting_blob=True, network_id_matches=True,
    ) == 1687
    struct.pack_into("<i", payload, 1691, -43)
    assert list(body.iter_repeated_body_hash_fields(payload, meeting_blob=True)) == []


def test_timed_referenced_slot_requires_preview_and_all_clocks(tmp_path, monkeypatch):
    from datetime import datetime, timezone

    from hxdecode.extract import MessageTimes

    display = datetime(2026, 1, 2, 12, tzinfo=timezone.utc)
    sent = display.replace(hour=10)
    times = MessageTimes(sent, display)
    preview = "This fixture has a long exact preview for the alternate body reference."
    html = f"<html><p>{preview} Full body.</p></html>".encode()
    store = fake_store(monkeypatch, tmp_path, [(0x0290, 42, html)])
    index = body.BodyIndex(store)
    monkeypatch.setattr(body, "extract_dotnet_timestamp", lambda _: display)
    monkeypatch.setattr(body, "decode_rich_message_times", lambda *_: times)

    result = index.get_timed_referenced_slot_body(42, display, times, preview, None)
    assert (result.source, result.source_offset) == ("timed_referenced_slot", 4096)
    assert index.get_timed_referenced_slot_body(42, display, MessageTimes(display, display), preview, None) is None
    assert index.get_timed_referenced_slot_body(42, display, times, "Full body.", None) is None
    assert index.get_timed_referenced_slot_body(42, sent, times, preview, None) is None


def test_referenced_slot_accepts_unique_same_time_sync_identity(tmp_path, monkeypatch):
    from datetime import datetime, timezone

    from hxdecode.extract import MessageTimes

    display = datetime(2026, 1, 2, 12, tzinfo=timezone.utc)
    preview = "This exact excerpt identifies the fixture body when read from its pointer."
    html = f"<html><p>{preview} The rest of the body.</p></html>".encode()
    store = fake_store(monkeypatch, tmp_path, [(0x0290, 42, html)])
    index = body.BodyIndex(store)
    monkeypatch.setattr(body, "extract_dotnet_timestamp", lambda _: display)
    monkeypatch.setattr(body, "decode_rich_message_times", lambda *_: MessageTimes(display, display))
    first, second = "<fixture@example.test>", "<other@example.test>"
    monkeypatch.setattr(body, "message_id_candidates", lambda _: frozenset({first, second}))

    result = index.get_timed_referenced_slot_body(42, display, None, preview, None, corroborated_ids=frozenset({first}))
    assert (result.source, result.source_offset, result.sync_identity) == ("sync_display_referenced_slot", 4096, first)
    assert index.get_timed_referenced_slot_body(42, display, None, preview, second, corroborated_ids=frozenset({first})) is None
    assert index.get_timed_referenced_slot_body(42, display, None, preview, None, corroborated_ids=frozenset({first, second})) is None
    assert index.get_timed_referenced_slot_body(
        42, display, MessageTimes(display.replace(hour=10), display), preview, None, corroborated_ids=frozenset({first}),
    ) is None
