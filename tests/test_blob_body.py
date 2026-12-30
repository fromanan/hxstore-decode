from datetime import datetime, timezone
import struct

from hxdecode.blob import BlobDecode
from hxdecode.blob_body import BlobBodyIndex, decode_rich_mail_repeated_text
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


def test_indexed_body_requires_a_unique_address_matching_time_and_identity():
    index = BlobBodyIndex()
    index.add(blob())
    assert index.resolve_indexed({512}, WHEN, None).offset == 512
    assert index.resolve_indexed({512}, WHEN, MSG_ID).offset == 512
    assert index.resolve_indexed({512, 1024}, WHEN, None) is None
    assert index.resolve_indexed({512}, WHEN.replace(day=2), None) is None
    assert index.resolve_indexed({512}, WHEN, "<other@example.test>") is None


def test_decodes_reference_only_from_verified_message_header():
    from hxdecode.blob_body import decode_blob_body_reference

    data = bytearray(298)
    struct.pack_into("<IIHHI", data, 8, 1, len(data), 6, 0x0570, 123)
    struct.pack_into("<H", data, 44, 0x00BF)
    struct.pack_into("<I", data, 294, 456)
    assert decode_blob_body_reference(123, data) == 456
    assert decode_blob_body_reference(124, data) is None
    assert decode_blob_body_reference(123, data[:-1]) is None
    struct.pack_into("<H", data, 44, 0x004D)
    assert decode_blob_body_reference(123, data) is None


def test_indexed_multi_id_body_requires_all_blob_candidates_in_header():
    second = "<second@example.test>"
    index = BlobBodyIndex()
    index.add(blob(ids=f"{MSG_ID}\0{second}"))
    assert index.resolve(MSG_ID, WHEN) is None
    assert index.resolve_indexed({512}, WHEN, MSG_ID) is None
    assert index.resolve_indexed({512}, WHEN, None, frozenset({MSG_ID})) is None
    assert index.resolve_indexed({512}, WHEN, None, frozenset({MSG_ID, second})).offset == 512
    assert index.resolve_indexed(
        {512}, WHEN, None, frozenset({MSG_ID, second, "<extra@example.test>"})
    ).offset == 512
    assert index.resolve_indexed(
        {512}, WHEN, None, frozenset({MSG_ID, "<extra@example.test>"})
    ) is None


def test_preview_requires_long_prefix_and_rejects_conflicting_bodies():
    prefix = "A long preview from the synthetic message body."
    index = BlobBodyIndex()
    index.add(blob(text=prefix + " More content."))
    ids = frozenset({MSG_ID})
    assert index.resolve_preview(ids, WHEN, prefix).offset == 512
    assert index.resolve_preview(ids, WHEN, prefix[:20]) is None
    assert index.resolve_preview(ids, WHEN, prefix, "<other@example.test>") is None
    assert index.resolve_preview(ids, WHEN.replace(day=2), prefix) is None
    index.add(blob(1024, text="A different synthetic body."))
    assert index.resolve_preview(ids, WHEN, prefix) is None


def test_preview_allows_whitespace_differences_without_dropping_other_characters():
    index = BlobBodyIndex()
    index.add(blob(text="A complete invoice <span>number</span>42 appears in this synthetic message."))
    ids = frozenset({MSG_ID})
    preview = "A complete invoice number 42 appears in this synthetic message."
    assert index.resolve_preview(ids, WHEN, preview).offset == 512
    assert index.resolve_preview(ids, WHEN, preview.replace("42", "43")) is None


def test_indexed_time_mismatch_requires_exact_ids_and_matching_preview():
    prefix = "A long preview from the indexed synthetic message."
    index = BlobBodyIndex()
    index.add(blob(text=prefix))
    different_time = WHEN.replace(day=2)
    ids = frozenset({MSG_ID})
    assert index.resolve_indexed({512}, different_time, None, ids, prefix).offset == 512
    assert index.resolve_indexed({512}, different_time, None, ids, prefix[:20]) is None
    assert index.resolve_indexed({512}, different_time, None, ids, prefix + " extra") is None
    assert index.resolve_indexed(
        {512}, different_time, None, ids | {"<extra@example.test>"}, prefix
    ) is None


def test_indexed_missing_timestamps_require_exact_identity_and_preview():
    prefix = "A long preview from the indexed synthetic message."
    original = blob(text=prefix)
    payload = original.payload.replace(DOTNET_SENTINEL, bytes(8))
    index = BlobBodyIndex()
    index.add(BlobDecode(512, 20, len(payload), "decoded", payload))
    ids = frozenset({MSG_ID})
    assert index.resolve(MSG_ID, WHEN) is None
    assert index.resolve_indexed({512}, None, None, ids) is None
    assert index.resolve_indexed({512}, None, None, ids, prefix).offset == 512


def test_external_blob_reference_requires_exact_header_and_preview(tmp_path):
    import gzip

    prefix = "A matching prefix from the cached synthetic Outlook message."
    original = blob()
    reference = "~/Files/S0/7/EFMData/fixture.dat"
    path = tmp_path / reference[2:]
    path.parent.mkdir(parents=True)
    with gzip.open(path, "wb") as stream:
        stream.write(f"<html><body>{prefix} More text.</body></html>".encode())

    payload = original.payload + b"\0\0" + reference.encode("utf-16-le")
    index = BlobBodyIndex()
    index.add_external_references(BlobDecode(512, 20, len(payload), "decoded", payload), tmp_path)
    ids = frozenset({MSG_ID})
    result = index.resolve_external_preview(tmp_path, ids, WHEN, prefix, MSG_ID)
    assert result.source_file == reference[2:] and result.offset == 512
    assert index.resolve_external_preview(tmp_path, ids, WHEN, prefix + " different", MSG_ID) is None
    assert index.resolve_external_preview(tmp_path, ids | {"<other@example.test>"}, WHEN, prefix, None) is None


def test_body_by_message_times_requires_exact_distinct_times_and_preview():
    prefix = "A long preview that matches this synthetic body exactly."
    original = blob(text=prefix + " Remaining body.")
    anchor = original.payload.find(DOTNET_SENTINEL)
    data = bytearray(original.payload.ljust(anchor + 560, b"\0"))
    received_ticks = struct.unpack_from("<Q", data, anchor + 8)[0]
    struct.pack_into("<Q", data, anchor + 448, received_ticks - 10_000_000)
    struct.pack_into("<Q", data, anchor + 552, received_ticks)
    from datetime import timedelta
    sent = WHEN - timedelta(seconds=1)
    index = BlobBodyIndex()
    index.add(BlobDecode(512, 20, len(data), "decoded", bytes(data)))
    ids = frozenset({MSG_ID})
    assert index.resolve_by_message_times(ids, sent, WHEN, prefix, MSG_ID).offset == 512
    assert index.resolve_by_message_times(ids, WHEN, WHEN, prefix, MSG_ID) is None
    assert index.resolve_by_message_times(ids, sent, WHEN, prefix, "<unknown@example.test>") is None
    assert index.resolve_by_message_times(ids, sent, WHEN, prefix + " mismatch", MSG_ID) is None

    shorter = prefix[:30]
    assert index.resolve_by_message_times(ids, sent, WHEN, shorter, MSG_ID) is None
    assert index.resolve_by_message_times(ids, sent, WHEN, shorter, MSG_ID, display_time=sent) is None
    assert index.resolve_by_message_times(ids, sent, WHEN, shorter, MSG_ID, display_time=WHEN).offset == 512

    extra = bytes(data) + "\0<quoted@example.test>\0".encode("utf-16-le")
    with_extra = BlobBodyIndex()
    with_extra.add(BlobDecode(1024, 20, len(extra), "decoded", extra))
    assert with_extra.resolve_by_message_times(ids, sent, WHEN, prefix, MSG_ID).offset == 1024
    assert with_extra.resolve_by_message_times(frozenset(), sent, WHEN, prefix, MSG_ID) is None
    conflicting = extra.replace(b"Remaining body.", b"Different body.")
    with_extra.add(BlobDecode(2048, 20, len(conflicting), "decoded", conflicting))
    assert with_extra.resolve_by_message_times(ids, sent, WHEN, prefix, MSG_ID) is None


def test_body_hash_recovery_requires_confirmed_identity_preview_and_unique_body():
    from dataclasses import replace

    index = BlobBodyIndex()
    prefix = "This fixture has a sufficiently long corroborated preview."
    key = -417831

    def candidate(offset, text):
        item = blob(offset, text)
        payload = item.payload.ljust(1671, b"\0") + struct.pack("<ii", key, key)
        return replace(item, payload=payload, declared_size=len(payload))

    index.add(candidate(512, prefix + " First body."))
    assert index.resolve_by_body_hash(MSG_ID, str(key), prefix).offset == 512
    assert index.resolve_by_body_hash("<other@example.test>", str(key), prefix) is None
    assert index.resolve_by_body_hash(MSG_ID, str(key + 1), prefix) is None
    assert index.resolve_by_body_hash(MSG_ID, str(key), "This fixture") is None
    index.add(candidate(1024, prefix + " Conflicting body."))
    assert index.resolve_by_body_hash(MSG_ID, str(key), prefix) is None


def test_rich_blob_record_id_requires_all_repeated_fields_and_mail_marker():
    from dataclasses import replace
    from hxdecode.blob_body import decode_rich_blob_record_id

    sample = blob()
    payload = bytearray(sample.payload.ljust(111, b"\0"))
    for offset in (39, 59, 67, 87, 107):
        struct.pack_into("<I", payload, offset, 123456)
    candidate = replace(sample, payload=bytes(payload))
    assert decode_rich_blob_record_id(candidate) == 123456
    payload[87] ^= 1
    assert decode_rich_blob_record_id(replace(candidate, payload=bytes(payload))) is None


def test_rich_blob_record_id_requires_matching_prefix_for_mail_subtypes():
    from dataclasses import replace
    from hxdecode.blob_body import OUT_OF_OFFICE_CLASS, decode_rich_blob_record_id

    for prefix, subtype in ((2, OUT_OF_OFFICE_CLASS), (4, "IPM.Schedule.Meeting.Request")):
        payload = bytearray(112)
        struct.pack_into("<I", payload, 0, prefix)
        for offset in (39, 59, 67, 87, 107):
            struct.pack_into("<I", payload, offset, 123456)
        payload.extend(subtype.encode("utf-16-le"))
        candidate = replace(blob(), payload=bytes(payload))
        assert decode_rich_blob_record_id(candidate) == 123456
        struct.pack_into("<I", payload, 0, 3)
        assert decode_rich_blob_record_id(replace(candidate, payload=bytes(payload))) is None


def test_network_body_without_display_time_requires_unique_index_target(monkeypatch):
    from datetime import timedelta
    from hxdecode.extract import MessageTimes

    network = "12345678-1234-4abc-8def-1234567890ab"
    sent, received = WHEN - timedelta(seconds=1), WHEN
    monkeypatch.setattr(
        "hxdecode.blob_body.decode_rich_message_times", lambda *_: MessageTimes(sent, received),
    )
    strings = f"IPM.Note\0{MSG_ID}\0{network}\0".encode("utf-16-le")
    material = bytearray((struct.pack("<I", 2) + strings).ljust(1700, b"\0"))
    struct.pack_into("<ii", material, 1671, 42, 42)
    material.extend(b"<html><body>Fixture</body></html>")
    index = BlobBodyIndex()
    index.add(BlobDecode(512, 20, len(material), "decoded", bytes(material)))
    args = MSG_ID, network, "42", WHEN, sent, received
    assert index.resolve_network_body(*args) is None
    assert index.resolve_network_body(*args, indexed_offsets={512, 1024}) is None
    assert index.resolve_network_body(*args, indexed_offsets={512}).offset == 512
    assert index.resolve_network_body(MSG_ID, network, "42", None, sent, received, indexed_offsets={512}).offset == 512
    assert index.resolve_network_body(MSG_ID, network, "42", None, sent, received) is None
    assert index.resolve_network_body(MSG_ID, network, "43", WHEN, sent, received, indexed_offsets={512}) is None


def test_prefix_four_early_hash_resolves_only_matching_meeting(monkeypatch):
    from datetime import timedelta
    from hxdecode.extract import MessageTimes

    marker = "IPM.Schedule.Meeting.Request"
    network = "12345678-1234-4abc-8def-1234567890ab"
    sent = WHEN - timedelta(seconds=1)
    monkeypatch.setattr("hxdecode.blob_body.decode_rich_message_times", lambda *_: MessageTimes(sent, WHEN))
    fixture = blob(ids=f"{MSG_ID}\0{network}", marker=marker)
    header, html = fixture.payload.split(b"<html>", 1)
    payload = bytearray(header.ljust(1700, b"\0"))
    struct.pack_into("<I", payload, 0, 4)
    struct.pack_into("<ii", payload, 1687, -42, -42)
    payload.extend(b"<html>" + html)
    index = BlobBodyIndex()
    index.add(BlobDecode(fixture.offset, 20, len(payload), "decoded", bytes(payload)))

    resolve = index.resolve_network_body
    args = MSG_ID, network, "-42", WHEN, sent, WHEN
    assert resolve(*args, message_class=marker).offset == fixture.offset
    assert resolve(*args, message_class="IPM.Note") is None
    assert resolve(MSG_ID, network, "-43", WHEN, sent, WHEN, message_class=marker) is None
    assert resolve(MSG_ID, network, "-42", WHEN, WHEN, sent, message_class=marker) is None
    assert resolve(MSG_ID, network.replace("ab", "ac"), "-42", WHEN, sent, WHEN, message_class=marker) is None


def test_referenced_meeting_requires_class_times_and_full_preview_phrase(monkeypatch):
    from dataclasses import replace
    from datetime import timedelta
    from hxdecode.extract import MessageTimes

    sent = WHEN - timedelta(seconds=1)
    monkeypatch.setattr("hxdecode.blob_body.decode_rich_message_times", lambda *_: MessageTimes(sent, WHEN))
    marker = "IPM.Schedule.Meeting.Request"
    phrase = "This entire meeting preview must occur as a single contiguous phrase in the complete fixture."
    candidate = blob(text=f"Header information. {phrase} Footer information.", marker=marker)
    item = replace(candidate, payload=b"\x04\0\0\0" + candidate.payload[4:])
    index = BlobBodyIndex()
    index.add(item)
    lookup = index.resolve_referenced_meeting_body
    assert lookup(item.offset, marker, MSG_ID, WHEN, sent, WHEN, phrase) is not None
    assert lookup(item.offset, "IPM.Note", MSG_ID, WHEN, sent, WHEN, phrase) is None
    assert lookup(item.offset, marker, MSG_ID, WHEN + timedelta(seconds=1), sent, WHEN, phrase) is None
    assert lookup(item.offset, marker, MSG_ID, WHEN, sent, WHEN, phrase + " Changed.") is None


def test_rich_envelope_requires_adjacent_message_id_and_close_scan_clock():
    import base64
    import json
    from datetime import datetime, timezone
    from hxdecode.blob_body import corroborate_rich_blob_envelope

    fields = {
        "IsUrlBeingScanned": "", "UrlWriteTime": "12/4/2026 1:02:03 PM",
        "ASDirectionality": "1", "PhishEdu": "0", "MsgScanSuspicionLevel": "0",
    }
    token = base64.b64encode(json.dumps(fields, separators=(",", ":")).encode()).decode()
    mid = "<mail@example.test>"
    receive = datetime(2026, 12, 4, 13, 2, tzinfo=timezone.utc)
    payload = token.encode("utf-16-le")
    assert corroborate_rich_blob_envelope(payload, ["IPM.Note", "<related@example.test>", mid], mid, receive)
    assert not corroborate_rich_blob_envelope(payload, ["IPM.Note", "other", mid], mid, receive)
    assert not corroborate_rich_blob_envelope(payload, ["IPM.Note", mid], mid, receive.replace(minute=0))


def test_meeting_reference_requires_exact_timezone_boundary():
    from hxdecode.blob_body import corroborate_rich_meeting_reference

    reference = "1234abcd" * 14
    payload = "Example Standard Time\0".encode("utf-16-le") + reference.encode() + b"x\0"
    assert corroborate_rich_meeting_reference(payload, reference)
    assert not corroborate_rich_meeting_reference(payload, reference[:-1])
    assert not corroborate_rich_meeting_reference(payload[30:], reference)
    assert not corroborate_rich_meeting_reference(payload + payload, reference)
def test_prefix_three_two_ids_require_a_unique_adjacent_pair():
    from hxdecode.blob_body import decode_local_mail_message_id

    alternate, primary = "<alternate@example.test>", "<primary@example.test>"
    strings = ["IPM.Note", "subject", alternate, primary, "body"]
    assert decode_local_mail_message_id(strings, allow_adjacent_pair=True) == primary
    assert decode_local_mail_message_id(strings, allow_adjacent_pair=False) is None
    assert decode_local_mail_message_id(strings + [alternate], allow_adjacent_pair=True) is None
    assert decode_local_mail_message_id(["IPM.Note", alternate, "padding", primary], allow_adjacent_pair=True) is None
    assert decode_local_mail_message_id(["IPM.Note", "subject", primary], allow_adjacent_pair=False) == primary


def test_repeated_rich_subject_requires_both_envelopes_and_complete_unicode():
    network = "00000000-0000-0000-0000-000000000001"
    title = "会議 – Résumé 📧"
    fields = ["IPM.Note", "Sender", network, "IPM.Note", MSG_ID, "Conversation", title, title]

    def payload(values):
        return ("\0".join(values) + "\0").encode("utf-16-le")

    assert decode_rich_mail_repeated_text(payload(fields), network, MSG_ID) == title
    assert decode_rich_mail_repeated_text(payload(fields), network, "<wrong@example.test>") is None
    assert decode_rich_mail_repeated_text(payload(fields), network + "x", MSG_ID) is None
    assert decode_rich_mail_repeated_text(payload(fields[:-1]), network, MSG_ID) is None
    assert decode_rich_mail_repeated_text(payload(fields[:-1] + [title + "x"]), network, MSG_ID) is None


def test_rich_mail_identity_pair_requires_three_envelopes_and_byte_boundaries():
    from hxdecode.blob_body import decode_rich_mail_identity_pair

    earlier = "<context@example.test>"
    fields = ["IPM.Note", "Sender", "IPM.Note", "Topic", "IPM.Note", "Preview", earlier, MSG_ID]
    payload = ("\0".join(fields) + "\0").encode("utf-16-le")
    assert decode_rich_mail_identity_pair(payload, fields) == (earlier, MSG_ID)
    assert decode_rich_mail_identity_pair(payload[:-2], fields) is None
    assert decode_rich_mail_identity_pair(payload, fields[2:]) is None
    assert decode_rich_mail_identity_pair(payload + payload, fields) is None


def test_mixed_header_primary_candidate_uses_first_envelope_and_exact_bytes():
    from hxdecode.blob_body import decode_mixed_header_leading_primary_candidate

    record_id = 123
    payload = bytearray(64)
    struct.pack_into("<IIHHI", payload, 8, 1, 128, 6, 0x0570, record_id)
    struct.pack_into("<H", payload, 44, 0x00BF)
    envelope = ("\0".join(["IPM.Note", "Preview", "<other@example.test>", MSG_ID]) + "\0").encode("utf-16-le")
    payload.extend(envelope)
    payload.extend("IPM.Note\0<second@example.test>\0".encode("utf-16-le"))

    assert decode_mixed_header_leading_primary_candidate(bytes(payload), record_id) == MSG_ID
    assert decode_mixed_header_leading_primary_candidate(bytes(payload), record_id + 1) is None
    assert decode_mixed_header_leading_primary_candidate(bytes(payload) + envelope, record_id) is None
    struct.pack_into("<H", payload, 44, 0x004D)
    assert decode_mixed_header_leading_primary_candidate(bytes(payload), record_id) is None


def test_prefix_two_subject_requires_address_boundary_and_contiguous_fields():
    from hxdecode.blob_body import decode_prefix_two_mail_subject

    identity = "<primary@example.test>"
    title = "Recovered subject"
    fields = ["recipient@example.test", "Two", "Three", "Four", "Five", "Six", "Seven",
              identity, "Marker", title, title]

    def encoded(parts, prefix=b"\x02\0\0\0"):
        return prefix + ("\0".join(parts) + "\0").encode("utf-16le")

    assert decode_prefix_two_mail_subject(encoded(fields), identity) == title
    assert decode_prefix_two_mail_subject(encoded(["Earlier subject", *fields[1:]]), identity) is None
    assert decode_prefix_two_mail_subject(encoded([*fields[:-1], "Different subject"]), identity) is None
    assert decode_prefix_two_mail_subject(encoded([*fields, identity]), identity) is None
    assert decode_prefix_two_mail_subject(encoded(fields, bytes(4)), identity) is None
    separated = encoded(fields).replace("Marker\0".encode("utf-16le"), "Marker\0\0".encode("utf-16le"))
    assert decode_prefix_two_mail_subject(separated, identity) is None


def test_prefix_zero_subject_rejects_unanchored_or_conflicting_titles():
    from hxdecode.blob_body import decode_prefix_zero_mail_subject

    identity = "<primary@example.test>"
    fields = ["recipient@example.test", "Context", "IPM.Note", identity, "Marker", "Title", "Title"]

    def encoded(parts):
        return bytes(4) + ("\0".join(parts) + "\0").encode("utf-16le")

    assert decode_prefix_zero_mail_subject(encoded(fields), identity) == "Title"
    assert decode_prefix_zero_mail_subject(encoded(["Earlier subject", *fields[1:]]), identity) is None
    assert decode_prefix_zero_mail_subject(encoded([*fields[:-1], "Other title"]), identity) is None
    conflict = encoded(fields + fields[:-2] + ["Other title", "Other title"])
    assert decode_prefix_zero_mail_subject(conflict, identity) is None


def test_prefix_two_network_boundary_requires_exact_unique_identity():
    from hxdecode.blob_body import decode_prefix_two_mail_subject

    identity = "<primary@example.test>"
    network_id = "12345678-90ab-1234-5678-90abcdef1234"
    fields = ["IPM.Note", "Context", network_id, "Display name", "recipient@example.test",
              "First marker", "Second marker", "Third marker", "Fourth marker",
              identity, "Marker", "Verified title", "Verified title"]

    def encoded(parts):
        return b"\x02\0\0\0" + ("\0".join(parts) + "\0").encode("utf-16le")

    assert decode_prefix_two_mail_subject(encoded(fields), identity, network_id=network_id) == "Verified title"
    assert decode_prefix_two_mail_subject(encoded(fields), identity) is None
    assert decode_prefix_two_mail_subject(encoded([*fields, network_id]), identity, network_id=network_id) is None
    assert decode_prefix_two_mail_subject(encoded(fields), identity, network_id="different") is None


def test_prefix_two_leading_mail_layout_rejects_shifted_subject_boundary():
    from hxdecode.blob_body import decode_prefix_two_mail_subject

    identity = "<primary@example.test>"
    network_id = "12345678-90ab-1234-5678-90abcdef1234"
    fields = ["IPM.Note", "Context", network_id, "Display name", "recipient@example.test",
              "First marker", "Second marker", identity, "Marker", "Verified title", "Verified title"]

    def encoded(parts):
        return b"\x02\0\0\0" + ("\0".join(parts) + "\0").encode("utf-16le")

    assert decode_prefix_two_mail_subject(encoded(fields), identity, network_id=network_id) == "Verified title"
    assert decode_prefix_two_mail_subject(encoded(["Earlier title", *fields]), identity, network_id=network_id) is None
    assert decode_prefix_two_mail_subject(encoded(fields), identity, network_id="different") is None


def test_prefix_two_dual_id_subject_requires_the_verified_primary_and_network_ids():
    from hxdecode.blob_body import decode_prefix_two_dual_id_subject

    primary = "<primary@example.test>"
    other = "<other@example.test>"
    network = "12345678-90ab-1234-5678-90abcdef1234"
    head = ["IPM.Note", "Context", network, "Display name", "one@example.test", "One"]
    tail = ["Marker", other, primary, "Marker", "Verified title", "Verified title"]

    def encoded(parts):
        return b"\x02\0\0\0" + ("\0".join(parts) + "\0").encode("utf-16le")

    for extra in ([], ["two@example.test", "Two"]):
        fields = head + extra + tail
        assert decode_prefix_two_dual_id_subject(encoded(fields), primary, network) == "Verified title"
        assert decode_prefix_two_dual_id_subject(encoded(fields), other, network) is None
        assert decode_prefix_two_dual_id_subject(encoded(fields), primary, "wrong") is None
    assert decode_prefix_two_dual_id_subject(encoded(head + ["invalid address", "Two"] + tail),
                                             primary, network) is None


def test_prefix_two_pre_id_subject_uses_earlier_field_not_repeated_text():
    from hxdecode.blob_body import decode_prefix_two_pre_id_subject

    primary = "<primary@example.test>"
    network = "12345678-90ab-1234-5678-90abcdef1234"
    head = ["IPM.Note", "Context", network, "IPM.Note", "Marker", "Verified title"]
    tail = [primary, "Repeated text", "Repeated text"]

    def encoded(parts):
        return b"\x02\0\0\0" + ("\0".join(parts) + "\0").encode("utf-16le")

    for extra in ([], ["Extra field"]):
        fields = head + extra + tail
        assert decode_prefix_two_pre_id_subject(encoded(fields), primary, network) == "Verified title"
        assert decode_prefix_two_pre_id_subject(encoded(fields), primary, "wrong") is None
    assert decode_prefix_two_pre_id_subject(encoded(head[:-1] + tail), primary, network) is None
    assert decode_prefix_two_pre_id_subject(encoded(head + tail[:-1] + ["Different"]), primary, network) is None


def test_prefix_three_sender_requires_the_address_after_the_second_marker():
    from hxdecode.blob_body import decode_prefix_three_mail_sender, decode_prefix_three_mail_sender_address

    identity = "<primary@example.test>"
    sender = "sender@example.test"
    recipient = "recipient@example.test"
    fields = ["IPM.Note", "One", "Two", "Three", "IPM.Note", "Four", "Five", "Six",
              "Seven", sender, "Nine", "Ten", "Eleven", "Twelve", "Marker",
              identity, recipient, "IPM.Note"]

    def encoded(parts):
        return b"\x03\0\0\0" + ("\0".join(parts) + "\0").encode("utf-16le")

    assert decode_prefix_three_mail_sender_address(encoded(fields), identity) == sender
    assert decode_prefix_three_mail_sender(encoded(fields), identity) == (sender, "Nine")
    broken_pair = encoded(fields).replace((sender + "\0").encode("utf-16le"),
                                          (sender + "\0\0").encode("utf-16le"))
    assert decode_prefix_three_mail_sender(broken_pair, identity) == (sender, None)
    shifted = fields.copy()
    shifted[8], shifted[9] = shifted[9], shifted[8]
    assert decode_prefix_three_mail_sender_address(encoded(shifted), identity) is None
    assert decode_prefix_three_mail_sender_address(encoded(fields[:-2] + [sender, "IPM.Note"]),
                                                   identity) is None


def test_repeated_body_reference_requires_matching_words_and_typed_header():
    from hxdecode.blob_body import decode_repeated_body_reference

    data = bytearray(358)
    struct.pack_into("<IIHHI", data, 8, 1, len(data), 6, 0x0570, 123)
    struct.pack_into("<H", data, 44, 0x00BF)
    struct.pack_into("<I", data, 334, 456)
    struct.pack_into("<I", data, 354, 456)
    assert decode_repeated_body_reference(123, data) == 456
    assert decode_repeated_body_reference(124, data) is None
    struct.pack_into("<I", data, 354, 457)
    assert decode_repeated_body_reference(123, data) is None


def test_repeated_reference_requires_unique_offset_exact_id_and_preview_prefix():
    index = BlobBodyIndex()
    phrase = "Fixture text long enough to establish the exact opening preview."
    index.add(blob(512, phrase + " Remaining body."))
    index.add(blob(1024, phrase, ids=MSG_ID + "\0<second@example.test>"))
    index.add(blob(1536, "Different opening. " + phrase))

    assert index.resolve_repeated_reference({512}, MSG_ID, phrase).offset == 512
    assert index.resolve_repeated_reference({512, 1024}, MSG_ID, phrase) is None
    assert index.resolve_repeated_reference({512}, "<other@example.test>", phrase) is None
    assert index.resolve_repeated_reference({1024}, MSG_ID, phrase) is None
    assert index.resolve_repeated_reference({1536}, MSG_ID, phrase) is None
    assert index.resolve_repeated_reference({512}, MSG_ID, phrase[:20]) is None


def test_prefix_two_subject_after_repeated_sender_and_mail_class():
    from hxdecode.blob_body import decode_prefix_two_mail_subject

    network_id = "10000000-2000-3000-4000-500000000000"
    identity = "<fixture@example.test>"
    fields = [
        "IPM.Note", "Normal", network_id, "Metadata",
        "sender@example.test", "Fixture Sender", "recipient@example.test", "Fixture Recipient",
        "sender@example.test", "Fixture Sender", "IPM.Note", identity,
        "Short preview", "Verified title   ", "Verified title   ",
    ]

    def decode(values, corroborated_network=network_id):
        payload = b"\x02\0\0\0" + ("\0".join(values) + "\0").encode("utf-16le")
        return decode_prefix_two_mail_subject(payload, identity, network_id=corroborated_network)

    assert decode(fields) == "Verified title"
    assert decode(fields, "different") is None
    assert decode([*fields[:8], "other@example.test", *fields[9:]]) is None
    assert decode([*fields[:-1], "A different title"]) is None
    assert decode([*fields[:-1], "Verified title  "]) is None


def test_bounded_slot_subject_requires_complete_class_title_envelope():
    from hxdecode.blob_body import decode_prefix_two_bounded_slot_subject

    mid = "<bounded@example.test>"
    network = "10000000-2000-3000-4000-500000000001"
    fields = ["IPM.Note", "Normal", network, "Metadata", "sender@example.test", "Sender",
              "recipient@example.test", "Recipient", "IPM.Note", mid, "Preview",
              "Bounded title", "Bounded title"]
    payload = b"\x02\0\0\0" + ("\0".join(fields) + "\0").encode("utf-16le")
    assert decode_prefix_two_bounded_slot_subject(payload, mid, network, strings=fields) == "Bounded title"
    assert decode_prefix_two_bounded_slot_subject(payload[:-1], mid, network, strings=fields) is None
    assert decode_prefix_two_bounded_slot_subject(payload, mid, "different", strings=fields) is None
    assert decode_prefix_two_bounded_slot_subject(payload, mid, network, strings=[*fields, mid]) is None
