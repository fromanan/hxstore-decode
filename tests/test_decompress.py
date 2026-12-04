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
