"""Fixtures for slot-bounded recovery and the counts-only CLI."""

import struct

from click.testing import CliRunner

from hxdecode.cli import cli
from hxdecode.constants import HXSTORE_MAGIC, PAGE_SIZE
from hxdecode.decompress import decode_store_record
from hxdecode.parser import HxStoreFile


def write_store(path, tail):
    # Literal A followed by a match whose offset and length span the nominal
    # slot payload boundary. Its full output is 31 bytes, with 28 declared.
    raw = struct.pack("<Q", 7) + bytes([0x1F, ord("A"), 1])
    header = struct.pack("<Q8sIIII", 1, b"DATA0001", 8, len(raw), 36, 2)
    path.write_bytes(HXSTORE_MAGIC.ljust(PAGE_SIZE, b"\0") + (header + raw + tail).ljust(PAGE_SIZE, b"\0"))


def test_recovers_declared_payload(tmp_path):
    path = tmp_path / "HxStore.hxd"
    write_store(path, bytes([0, 11]))
    with HxStoreFile(path) as store:
        record = next(store.iter_data_records())
        assert decode_store_record(store, record) == (7, b"A" * 28, "recovered_slot_tail")


def test_keeps_partial_payload_if_overrun_is_unexpected(tmp_path):
    path = tmp_path / "HxStore.hxd"
    write_store(path, bytes([0, 10]))
    with HxStoreFile(path) as store:
        record = next(store.iter_data_records())
        assert decode_store_record(store, record) == (7, b"A", "length_mismatch")


def test_audit_emits_counts_only(tmp_path):
    path = tmp_path / "HxStore.hxd"
    write_store(path, bytes([0, 11]))
    result = CliRunner().invoke(cli, ["audit", "--path", str(path)])
    assert result.exit_code == 0
    assert "record_slots: 1" in result.output
    assert "recovered_slot_tail: 1" in result.output
    assert b"AAAA" not in result.output_bytes


def test_recovers_when_nominal_payload_ends_after_last_literal(tmp_path):
    path = tmp_path / "HxStore.hxd"
    # The nominal payload ends after A, omitting the complete match offset.
    # Adding the two in-slot bytes produces ten bytes for seven declared.
    raw = struct.pack("<Q", 7) + bytes([0x15, ord("A")])
    header = struct.pack("<Q8sIIII", 1, b"DATA0001", 8, len(raw), 15, 2)
    path.write_bytes(HXSTORE_MAGIC.ljust(PAGE_SIZE, b"\0") + (header + raw + b"\x01\x00").ljust(PAGE_SIZE, b"\0"))
    with HxStoreFile(path) as store:
        record = next(store.iter_data_records())
        assert decode_store_record(store, record) == (7, b"A" * 7, "recovered_slot_tail")


def test_recovers_tail_from_final_slot_of_multi_page_record(tmp_path):
    path = tmp_path / "HxStore.hxd"
    literal_length = PAGE_SIZE + 30
    extension, remainder = divmod(literal_length - 15, 255)
    compressed = bytes([0xF5]) + b"\xff" * extension + bytes([remainder]) + b"A" * literal_length
    raw = struct.pack("<Q", 7) + compressed
    expected = literal_length + 6  # the match emits nine bytes, three beyond declared
    header = struct.pack("<Q8sIIII", 1, b"DATA0001", 8, len(raw), 8 + expected, 4)
    pages = (header + raw + b"\x01\x00").ljust(PAGE_SIZE * 2, b"\0")
    path.write_bytes(HXSTORE_MAGIC.ljust(PAGE_SIZE, b"\0") + pages)
    with HxStoreFile(path) as store:
        record = next(store.iter_data_records())
        assert decode_store_record(store, record) == (7, b"A" * expected, "recovered_slot_tail")


def test_recovery_never_reads_tail_from_next_unoccupied_slot(tmp_path):
    path = tmp_path / "HxStore.hxd"
    literal_length = PAGE_SIZE + 412
    while True:
        extension, remainder = divmod(literal_length - 15, 255)
        compressed = bytes([0xF5]) + b"\xff" * extension + bytes([remainder]) + b"A" * literal_length
        if (32 + 8 + len(compressed)) % 512 == 0:
            break
        literal_length += 1
    raw = struct.pack("<Q", 7) + compressed
    header = struct.pack("<Q8sIIII", 1, b"DATA0001", 8, len(raw), 8 + literal_length + 6, 4)
    pages = (header + raw + b"\x01\x00").ljust(PAGE_SIZE * 3, b"\0")
    path.write_bytes(HXSTORE_MAGIC.ljust(PAGE_SIZE, b"\0") + pages)
    with HxStoreFile(path) as store:
        record = next(store.iter_data_records())
        assert decode_store_record(store, record)[2] == "length_mismatch"


def test_recovers_one_missing_offset_byte(tmp_path):
    path = tmp_path / "HxStore.hxd"
    raw = struct.pack("<Q", 7) + bytes([0x12, ord("A"), 1])
    header = struct.pack("<Q8sIIII", 1, b"DATA0001", 8, len(raw), 13, 2)
    path.write_bytes(HXSTORE_MAGIC.ljust(PAGE_SIZE, b"\0") + (header + raw + b"\x00").ljust(PAGE_SIZE, b"\0"))
    with HxStoreFile(path) as store:
        record = next(store.iter_data_records())
        assert decode_store_record(store, record) == (7, b"A" * 5, "recovered_slot_tail")


def test_slot_decode_failure_distinguishes_end_of_input_and_truncated_offset(tmp_path):
    from hxdecode.decompress import slot_decode_failure

    for block, expected in (
        (b"\x10A", ("input_exhausted", 0)),
        (b"\x10A\x01", ("truncated_offset", 1)),
    ):
        path = tmp_path / "HxStore.hxd"
        raw = struct.pack("<Q", 7) + block
        header = struct.pack("<Q8sIIII", 1, b"DATA0001", 8, len(raw), 36, 2)
        path.write_bytes(HXSTORE_MAGIC.ljust(PAGE_SIZE, b"\0") + (header + raw).ljust(PAGE_SIZE, b"\0"))
        with HxStoreFile(path) as store:
            assert slot_decode_failure(next(store.iter_data_records())) == expected


def test_unterminated_lz4_lengths_do_not_produce_a_match():
    from hxdecode.decompress import _lz4_block_decompress_lenient

    assert _lz4_block_decompress_lenient(b"\xf0\xff", 400) == (
        b"", 2, "truncated_literal_length",
    )
    assert _lz4_block_decompress_lenient(b"\x1fA\x01\x00\xff", 400) == (
        b"A", 5, "truncated_match_length",
    )


def test_audit_reports_structural_reason_for_incomplete_slots(tmp_path):
    path = tmp_path / "HxStore.hxd"
    write_store(path, bytes([0, 10]))
    result = CliRunner().invoke(cli, ["audit", "--path", str(path)])
    assert result.exit_code == 0
    assert "slot_failure_truncated_offset: 1" in result.output


def test_recovers_match_length_terminator_from_slot_padding(tmp_path):
    path = tmp_path / "HxStore.hxd"
    raw = struct.pack("<Q", 7) + b"\x1fA\x01\x00"
    header = struct.pack("<Q8sIIII", 1, b"DATA0001", 8, len(raw), 26, 2)
    path.write_bytes(HXSTORE_MAGIC.ljust(PAGE_SIZE, b"\0") + (header + raw).ljust(PAGE_SIZE, b"\0"))
    with HxStoreFile(path) as store:
        record = next(store.iter_data_records())
        assert decode_store_record(store, record) == (7, b"A" * 18, "recovered_slot_tail")


def test_reads_complete_data_slot_in_final_partial_page(tmp_path):
    path = tmp_path / "HxStore.hxd"
    primary = (bytes(8) + b"DATA0001" + struct.pack("<I", 8)).ljust(PAGE_SIZE, b"\0")
    raw = struct.pack("<Q", 7) + b"\x10A"
    header = struct.pack("<Q8sIIII", 1, b"DATA0001", 8, len(raw), 9, 2)
    prefix = HXSTORE_MAGIC.ljust(PAGE_SIZE, b"\0") + primary
    path.write_bytes(prefix + header + raw)
    with HxStoreFile(path) as store:
        [record] = store.iter_data_records()
        assert decode_store_record(store, record) == (7, b"A", "declared_length")
    path.write_bytes(prefix + header + raw[:-1])
    with HxStoreFile(path) as store:
        assert list(store.iter_data_records()) == []


def test_objects_audit_counts_unknown_types_without_printing_payload(tmp_path):
    from lz4.block import compress

    path = tmp_path / "HxStore.hxd"
    primary = (bytes(8) + b"DATA0001" + struct.pack("<I", 8)).ljust(PAGE_SIZE, b"\0")
    payload = bytearray(64)
    struct.pack_into("<IIHHI", payload, 8, 1, 100, 6, 0x0570, 17)
    struct.pack_into("<H", payload, 44, 0x00C9)
    section = struct.pack("<IHHIHH", 1, 5, 0x01B2, 1, 0, 0x01B1)
    payload += bytes.fromhex("00010000000001") + section + b"x" + b"mailbox fixture"
    encoded = compress(bytes(payload), store_size=False)
    blob = bytes(16) + struct.pack("<IIII", 8, len(encoded), len(payload), 4) + bytes(8) + encoded
    prefix = HXSTORE_MAGIC.ljust(PAGE_SIZE, b"\0") + primary
    path.write_bytes(prefix + blob.ljust(PAGE_SIZE, b"\0"))
    result = CliRunner().invoke(cli, ["audit", "--objects", "--path", str(path)])
    assert result.exit_code == 0
    assert "blob_object_0x00c9_unclassified: 1" in result.output
    assert "blob_section_0x01b2_0x01b1: 1" in result.output
    assert "mailbox fixture" not in result.output


def test_lz4_match_respects_overlap_and_output_limit():
    from hxdecode.decompress import _lz4_block_decompress_lenient

    assert _lz4_block_decompress_lenient(b"\x35abc\x03\x00", 11) == (
        b"abcabcabcab", 6, None,
    )
    assert _lz4_block_decompress_lenient(b"\x80abcdefgh\x08\x00", 12) == (
        b"abcdefghabcd", 11, None,
    )
