import random
import struct

from click.testing import CliRunner
import pytest
from lz4.block import compress

from hxdecode.blob import iter_blob_decodes
from hxdecode.cli import cli
from hxdecode.constants import HXSTORE_MAGIC, PAGE_SIZE, SLOT_SIZE
from hxdecode.parser import HxStoreFile


def header(compressed, declared):
    return bytes(16) + struct.pack("<IIII", 8, compressed, declared, 4) + bytes(8)


def block(payload):
    encoded = compress(payload, store_size=False)
    return header(len(encoded), len(payload)) + encoded


def store_with(tmp_path, blob_bytes, *, tail=b""):
    path = tmp_path / "HxStore.hxd"
    primary = (bytes(8) + b"DATA0001" + struct.pack("<I", 8)).ljust(PAGE_SIZE, b"\0")
    data = blob_bytes.ljust((len(blob_bytes) + PAGE_SIZE - 1) // PAGE_SIZE * PAGE_SIZE, b"\0")
    path.write_bytes(HXSTORE_MAGIC.ljust(PAGE_SIZE, b"\0") + primary + data + tail)
    return HxStoreFile(path)


def test_reads_independent_blobs_at_page_and_slot_starts(tmp_path):
    first, second = b"First fixture content", b"<html>Second fixture content</html>"
    source = block(first).ljust(SLOT_SIZE, b"\0") + block(second)
    with store_with(tmp_path, source) as store:
        result = list(iter_blob_decodes(store))
    assert [item.offset for item in result] == [2 * PAGE_SIZE, 2 * PAGE_SIZE + SLOT_SIZE]
    assert [item.payload for item in result] == [first, second]
    assert all(item.status == "decoded" for item in result)


def test_reads_contiguous_multi_page_payload(tmp_path):
    payload = random.Random(0).randbytes(PAGE_SIZE + 800)
    # Establish the secondary store ID before adding random continuation bytes.
    index = (bytes(8) + b"INDX0001" + struct.pack("<I", 7)).ljust(PAGE_SIZE, b"\0")
    with store_with(tmp_path, bytes(SLOT_SIZE) + block(payload), tail=index * 2) as store:
        result = list(iter_blob_decodes(store))
    assert len(result) == 1
    assert result[0].payload == payload


def test_invalid_header_does_not_hide_next_slot(tmp_path):
    invalid = header(2, 4096) + b"\xff\xff"
    source = invalid.ljust(SLOT_SIZE, b"\0") + block(b"Valid later record")
    with store_with(tmp_path, source) as store:
        result = list(iter_blob_decodes(store))
    assert [item.status for item in result] == ["invalid_lz4", "decoded"]


def test_invalid_blob_exports_prefix_diagnostics_without_payload(tmp_path):
    prefix = bytearray(71)
    struct.pack_into("<I", prefix, 0, 1)
    for offset in (39, 59, 67):
        struct.pack_into("<I", prefix, offset, 123)
    compressed = b"\xf0" + bytes([len(prefix) - 15]) + prefix + b"\0\0trailer"
    with store_with(tmp_path, header(len(compressed), 200) + compressed) as store:
        [result] = iter_blob_decodes(store)
    assert result.status == "invalid_lz4" and result.payload is None
    assert (result.decoded_prefix_bytes, result.failure_reason, result.prefix_record_id) == (71, "zero_offset", 123)
    assert result.decoded_prefix == bytes(prefix)
    assert result.compressed_bytes_remaining == len(b"trailer")


@pytest.mark.parametrize("closing_tag", [b"</html>", b""])
def test_object_audit_reports_failed_blob_evidence_without_content(tmp_path, closing_tag):
    prefix = "IPM.Note\0".encode("utf-16-le") + b"<html>Private fixture body" + closing_tag
    compressed = b"\xf0" + bytes([len(prefix) - 15]) + prefix + b"\0\0"
    with store_with(tmp_path, header(len(compressed), 200) + compressed) as store:
        result = CliRunner().invoke(cli, ["audit", "--objects", "--path", str(store.path)])

    assert result.exit_code == 0, result.output
    assert "blob_status_invalid_lz4: 1" in result.output
    assert "blob_failure_with_mail_class: 1" in result.output
    assert ("blob_failure_with_closed_html: 1" in result.output) == bool(closing_tag)
    assert "Private fixture body" not in result.output


def test_rejects_short_output_and_bounded_sizes(tmp_path):
    payload = b"Short fixture payload"
    encoded = compress(payload, store_size=False)
    short = header(len(encoded), len(payload) + 1) + encoded
    source = short.ljust(SLOT_SIZE, b"\0") + header(7000, 10)
    with store_with(tmp_path, source) as store:
        result = list(iter_blob_decodes(store, max_payload_bytes=100))
        with pytest.raises(ValueError, match="positive"):
            list(iter_blob_decodes(store, max_payload_bytes=0))
    assert [item.status for item in result] == ["length_mismatch", "size_limit"]


def test_rejects_source_overrun_and_non_blob_page_overlap(tmp_path):
    source = header(PAGE_SIZE + 200, 1000)
    with store_with(tmp_path, source) as store:
        assert next(iter_blob_decodes(store)).status == "outside_store"

    # A data page cannot be treated as a continuation of the preceding blob.
    primary = (bytes(8) + b"DATA0001" + struct.pack("<I", 8)).ljust(PAGE_SIZE, b"\0")
    with store_with(tmp_path, source, tail=primary) as store:
        assert next(iter_blob_decodes(store)).status == "overlaps_non_blob"


def test_reads_payload_continuation_in_final_partial_page(tmp_path):
    payload = random.Random(9).randbytes(PAGE_SIZE + 300)
    encoded = block(payload)
    with store_with(tmp_path, encoded[:PAGE_SIZE], tail=encoded[PAGE_SIZE:]) as store:
        [item] = iter_blob_decodes(store)
        assert item.status == "decoded" and item.payload == payload
    with store_with(tmp_path, encoded[:PAGE_SIZE], tail=encoded[PAGE_SIZE:-1]) as store:
        [item] = iter_blob_decodes(store)
        assert item.status == "outside_store" and item.payload is None


def test_reads_independent_blobs_in_final_partial_page(tmp_path):
    payload = b"Complete blob in a partial page"
    tail = bytes(SLOT_SIZE) + block(payload)
    with store_with(tmp_path, b"", tail=tail) as store:
        [item] = iter_blob_decodes(store)
        assert item.offset == 2 * PAGE_SIZE + SLOT_SIZE
        assert item.status == "decoded" and item.payload == payload
    with store_with(tmp_path, b"", tail=tail[:-1]) as store:
        [item] = iter_blob_decodes(store)
        assert item.status == "outside_store" and item.payload is None


def test_exact_lz4_length_does_not_validate_a_cross_page_candidate(tmp_path):
    from hxdecode.blob import read_indexed_blob_payload

    literal_size = PAGE_SIZE
    quotient, remainder = divmod(literal_size - 15, 255)
    compressed = b"\xf0" + b"\xff" * quotient + bytes([remainder]) + bytes(literal_size)
    candidate = header(len(compressed), literal_size) + compressed
    primary = bytes(8) + b"DATA0001" + struct.pack("<I", 8)
    tail = primary + candidate[PAGE_SIZE + len(primary):]
    with store_with(tmp_path, candidate[:PAGE_SIZE], tail=tail) as store:
        [item] = iter_blob_decodes(store)
        assert item.status == "overlaps_non_blob"
        assert item.first_non_blob_page == 3
        assert item.overlap_has_declared_length is True
        assert item.payload is None
        assert len(read_indexed_blob_payload(store, item.offset, len(candidate))) == literal_size
        assert read_indexed_blob_payload(store, item.offset, len(candidate) - 1) is None


def test_prefix_one_id_requires_both_header_signatures():
    from hxdecode.blob import decode_prefix_one_record_id

    payload = bytes.fromhex("01000000f00178563412000000003700")
    assert decode_prefix_one_record_id(payload) == 0x12345678
    assert decode_prefix_one_record_id(payload[:-1]) is None
    assert decode_prefix_one_record_id(payload[:4] + b"\x36\x09" + payload[6:]) is None


def test_alternate_prefix_one_id_requires_three_matching_fields():
    import struct

    from hxdecode.blob import decode_prefix_one_record_id

    payload = bytearray(71)
    payload[:16] = bytes.fromhex("01000000360978563412000000000127")
    for offset in (39, 59, 67):
        struct.pack_into("<I", payload, offset, 42)
    assert decode_prefix_one_record_id(payload) == 42
    assert decode_prefix_one_record_id(payload[:-1]) is None
    struct.pack_into("<I", payload, 59, 43)
    assert decode_prefix_one_record_id(payload) is None


def test_prefix_one_record_id_validates_header_tag_and_accepts_alternate_variant_bytes():
    import struct

    from hxdecode.blob import decode_prefix_one_record_id

    payload = bytearray(71)
    payload[:16] = bytes.fromhex("010000000310785634120000000001f4")
    for offset in (39, 59, 67):
        struct.pack_into("<I", payload, offset, 42)
    assert decode_prefix_one_record_id(payload) == 42
    payload[15] = 0xf3
    payload[14] = 0
    assert decode_prefix_one_record_id(payload) == 42
    payload[14] = 2
    assert decode_prefix_one_record_id(payload) is None


def test_repeated_blob_id_accepts_only_corroborated_layouts():
    import struct

    from hxdecode.blob import decode_repeated_blob_record_id

    payload = bytearray(163)
    payload[14] = 1
    struct.pack_into("<I", payload, 0, 5)
    for offset in (39, 59, 67, 87, 107):
        struct.pack_into("<I", payload, offset, 42)
    assert decode_repeated_blob_record_id(payload) == 42
    struct.pack_into("<I", payload, 107, 99)
    struct.pack_into("<I", payload, 159, 42)
    assert decode_repeated_blob_record_id(payload) is None
    struct.pack_into("<I", payload, 0, 2)
    assert decode_repeated_blob_record_id(payload) == 42
    assert decode_repeated_blob_record_id(payload[:-1]) is None
    payload[14] = 0
    assert decode_repeated_blob_record_id(payload) is None


def test_indexed_read_requires_exact_size_and_bounded_address(tmp_path):
    from hxdecode.blob import read_indexed_blob_payload

    payload = random.Random(4).randbytes(PAGE_SIZE + 500)
    encoded = block(payload)
    with store_with(tmp_path, encoded[:PAGE_SIZE], tail=encoded[PAGE_SIZE:]) as store:
        assert read_indexed_blob_payload(store, 2 * PAGE_SIZE, len(encoded)) == payload
        assert read_indexed_blob_payload(store, 2 * PAGE_SIZE, len(encoded) - 1) is None
        assert read_indexed_blob_payload(store, 2 * PAGE_SIZE + 1, len(encoded)) is None


def test_prefix_one_metadata_ids_require_both_repeated_identifiers():
    from hxdecode.blob import decode_prefix_one_metadata_ids

    payload = bytearray(119)
    struct.pack_into("<I", payload, 0, 1)
    for offset in (39, 59, 67):
        struct.pack_into("<I", payload, offset, 123)
    for offset in (87, 107, 115):
        struct.pack_into("<I", payload, offset, 456)
    assert decode_prefix_one_metadata_ids(payload) == (123, 456)
    assert decode_prefix_one_metadata_ids(payload[:-1]) is None
    struct.pack_into("<I", payload, 107, 789)
    assert decode_prefix_one_metadata_ids(payload) is None
    struct.pack_into("<I", payload, 59, 789)
    assert decode_prefix_one_metadata_ids(payload) is None
def test_shared_slot_header_requires_matching_store_and_both_lengths():
    from types import SimpleNamespace
    from hxdecode.blob import shares_slot_header

    header = SimpleNamespace(store_id=b"primary", type=8, size_a=100, size_b=200)
    store = SimpleNamespace(file_size=4096, primary_store_id=b"primary", read_slot_header=lambda *_: header)
    assert shares_slot_header(store, 512, 100, 200)
    assert not shares_slot_header(store, 512, 100, 199)
    assert not shares_slot_header(store, 4096, 100, 200)
    header.store_id = b"another"
    assert not shares_slot_header(store, 512, 100, 200)


def test_prefix_one_index_entries_require_repeated_ids_and_stride():
    from hxdecode.blob import find_prefix_one_index_references, iter_prefix_one_index_entries

    record_id = 0x12345678
    payload = bytearray(b"\x01\0\0\0" + bytes(193 * 4))
    for start, candidate in ((4, 21), (197, 22), (583, 24)):
        for part in (0, 16, 36, 64):
            struct.pack_into("<I", payload, start + part, record_id)
        for part in (88, 108, 128):
            struct.pack_into("<I", payload, start + part, candidate)
    entries = list(iter_prefix_one_index_entries(bytes(payload), record_id))
    assert [(entry.offset, entry.repeated_record_id) for entry in entries] == [(4, 21), (197, 22)]
    assert list(find_prefix_one_index_references(bytes(payload), 21)) == [(record_id, entries[0])]
    assert not list(find_prefix_one_index_references(bytes(payload), 24))
    struct.pack_into("<I", payload, 197 + 108, 0)
    assert not list(iter_prefix_one_index_entries(bytes(payload), record_id))
    assert not list(find_prefix_one_index_references(bytes(payload), 21))


def test_prefix_one_016a_references_require_root_and_unique_framed_members():
    from hxdecode.blob import iter_prefix_one_016a_references

    root, member, unrelated = 101, 201, 301
    payload = bytearray(100)
    payload[:16] = bytes.fromhex("01000000f00105000000000000003700")
    struct.pack_into("<HI", payload, 37, 0x0167, root)
    struct.pack_into("<HII", payload, 71, 0x02F8, member, 0)
    struct.pack_into("<HII", payload, 83, 0x02F8, unrelated, 1)
    assert list(iter_prefix_one_016a_references(payload, root, [member, unrelated])) == [(member, 73)]
    assert list(iter_prefix_one_016a_references(payload, root + 1, [member])) == []
    payload.extend(payload[71:81])
    assert list(iter_prefix_one_016a_references(payload, root, [member])) == []


def test_prefix_two_016a_references_require_a_unique_root_bracketed_pair():
    from hxdecode.blob import decode_prefix_two_016a_references

    root, first, second = 101, 201, 301
    payload = bytearray(122)
    struct.pack_into("<II", payload, 0, 2, root)
    struct.pack_into("<HIIIHII", payload, 26, 0x02F8, first, 0, 1, 0x02F8, second, 0)
    struct.pack_into("<I", payload, 118, root)
    assert decode_prefix_two_016a_references(payload, root, {first, second}) == ((first, 28), (second, 42))
    assert not decode_prefix_two_016a_references(payload, root, {first})
    assert not decode_prefix_two_016a_references(payload + payload[4:], root, {first, second})
    payload[118] = 0
    assert not decode_prefix_two_016a_references(payload, root, {first, second})


def test_prefix_one_102f0_reference_requires_repeated_root_and_target():
    from hxdecode.blob import decode_prefix_one_102f0_reference

    record_id, root_id, target_id = 42, 81, 131
    payload = bytearray(135)
    payload[:16] = bytes.fromhex("01000000f0012a000000000000003700")
    for offset in (67, 83, 103, 131):
        struct.pack_into("<I", payload, offset, root_id)
    for offset in (55, 75):
        struct.pack_into("<I", payload, offset, target_id)

    assert decode_prefix_one_102f0_reference(bytes(payload), record_id, root_id) == target_id
    assert decode_prefix_one_102f0_reference(bytes(payload[:-1]), record_id, root_id) is None
    assert decode_prefix_one_102f0_reference(bytes(payload), record_id + 1, root_id) is None
    assert decode_prefix_one_102f0_reference(bytes(payload), record_id, root_id + 1) is None
    struct.pack_into("<I", payload, 75, target_id + 1)
    assert decode_prefix_one_102f0_reference(bytes(payload), record_id, root_id) is None


def test_root_scoped_reference_pair_checks_both_ids_roots_and_padding():
    from hxdecode.blob import iter_root_scoped_reference_pairs

    target, root, tag = 42, 81, 322
    pair = bytearray(bytes(6) + struct.pack("<IIIIIIII", target, 0, tag, root, 0, target, 0, root))
    assert list(iter_root_scoped_reference_pairs(bytes(pair), root, {target})) == [(6, target, tag)]
    assert list(iter_root_scoped_reference_pairs(bytes(pair[:-1]), root, {target})) == []
    assert list(iter_root_scoped_reference_pairs(bytes(pair), root + 1, {target})) == []
    assert list(iter_root_scoped_reference_pairs(bytes(pair), root, {target + 1})) == []
    pair[26] ^= 1
    assert list(iter_root_scoped_reference_pairs(bytes(pair), root, {target})) == []


def test_folder_reference_section_requires_all_three_framed_fields():
    from hxdecode.blob import decode_011a_folder_reference_section

    root = 81
    payload = bytearray(353)
    for offset, tag, target in ((24, 213, 7), (144, 212, 8), (216, 2, 9)):
        struct.pack_into("<IIIIIIII", payload, offset, target, 0, tag, root, 0, target, 0, root)

    assert decode_011a_folder_reference_section(bytes(payload), root) == (7, 8, 9)
    assert decode_011a_folder_reference_section(bytes(payload[:-1]), root) is None
    assert decode_011a_folder_reference_section(bytes(payload), root + 1) is None
    payload[152] ^= 1
    assert decode_011a_folder_reference_section(bytes(payload), root) is None


def test_prefix_one_0190_back_reference_requires_the_self_id_and_all_peer_words():
    from hxdecode.blob import decode_prefix_one_0190_back_reference

    payload = bytearray(463)
    payload[0] = 1
    for offset in (39, 59, 67):
        payload[offset:offset + 4] = (42).to_bytes(4, "little")
    for offset in (199, 219, 227, 431, 451, 459):
        payload[offset:offset + 4] = (123).to_bytes(4, "little")

    assert decode_prefix_one_0190_back_reference(bytes(payload), 42) == 123
    assert decode_prefix_one_0190_back_reference(bytes(payload), 43) is None
    assert decode_prefix_one_0190_back_reference(bytes(payload[:-1]), 42) is None
    payload[431] ^= 1
    assert decode_prefix_one_0190_back_reference(bytes(payload), 42) is None


def test_prefix_six_catalog_id_requires_all_repeated_fields():
    from hxdecode.blob import decode_prefix_six_catalog_id

    payload = bytearray(143)
    payload[0] = 6
    assert decode_prefix_six_catalog_id(payload) is None
    for offset in (39, 59, 67, 87, 107, 139):
        payload[offset:offset + 4] = (1234).to_bytes(4, "little")
    assert decode_prefix_six_catalog_id(payload) == 1234
    assert decode_prefix_six_catalog_id(payload[:-1]) is None
    payload[139] ^= 1
    assert decode_prefix_six_catalog_id(payload) is None
