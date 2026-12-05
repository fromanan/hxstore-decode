import struct

import pytest

from hxdecode.allocation import AllocationSummary, read_allocation_audit, read_allocation_summary
from hxdecode.constants import (
    HEADER_BITMAP_OFFSET,
    HEADER_TOTAL_SIZE_OFFSET,
    HXSTORE_MAGIC,
    PAGE_SIZE,
    SLOT_SIZE,
)
from hxdecode.parser import HxStoreFile


def write_store(tmp_path, *, bitmap_offset=PAGE_SIZE, logical_size=3 * SLOT_SIZE, padding=0):
    data = bytearray(3 * PAGE_SIZE)
    data[:len(HXSTORE_MAGIC)] = HXSTORE_MAGIC
    struct.pack_into("<Q", data, HEADER_BITMAP_OFFSET, bitmap_offset)
    struct.pack_into("<Q", data, HEADER_TOTAL_SIZE_OFFSET, logical_size)
    # Mark three slots, including a noncontiguous bit beyond logical_size / SLOT_SIZE.
    data[PAGE_SIZE:PAGE_SIZE + 3] = b"\x03\x00\x80"
    path = tmp_path / "HxStore.hxd"
    path.write_bytes(data + bytes(padding))
    return path


def test_validates_bitmap_population_without_treating_size_as_scan_limit(tmp_path):
    with HxStoreFile(write_store(tmp_path)) as store:
        summary = read_allocation_summary(store)
    assert summary == AllocationSummary(PAGE_SIZE, 3, 24, 3)
    assert summary.unmarked_slots == 21


@pytest.mark.parametrize(
    "options",
    [
        {"bitmap_offset": 0},
        {"bitmap_offset": PAGE_SIZE + 1},
        {"bitmap_offset": PAGE_SIZE * 3},
        {"logical_size": 4 * SLOT_SIZE},
        {"logical_size": 3 * SLOT_SIZE + 1},
        {"padding": 1},
    ],
)
def test_rejects_unverified_bitmap_layouts(tmp_path, options):
    with HxStoreFile(write_store(tmp_path, **options)) as store:
        assert read_allocation_summary(store) is None


def test_accepts_slot_aligned_partial_page_when_bitmap_population_agrees(tmp_path):
    with HxStoreFile(write_store(tmp_path, padding=4 * SLOT_SIZE)) as store:
        summary = read_allocation_summary(store)
    assert summary == AllocationSummary(PAGE_SIZE, 4, 28, 3)


def test_rejects_ambiguous_trailing_bitmap_bits(tmp_path):
    path = write_store(tmp_path, padding=4 * SLOT_SIZE)
    data = bytearray(path.read_bytes())
    data[PAGE_SIZE:PAGE_SIZE + 4] = b"\x03\x00\x00\x80"
    path.write_bytes(data)
    with HxStoreFile(path) as store:
        assert read_allocation_summary(store) is None



def test_audit_preserves_population_mismatch_for_bounded_bitmap(tmp_path):
    with HxStoreFile(write_store(tmp_path, logical_size=4 * SLOT_SIZE)) as store:
        audit = read_allocation_audit(store)
        assert read_allocation_summary(store) is None
    assert audit.summary.allocated_slots == 3
    assert audit.header_slots == 4
    assert audit.population_delta == -1
    assert audit.marked_slots_in_page(0) is None


def test_counts_page_marks_without_selecting_a_bit_order(tmp_path):
    with HxStoreFile(write_store(tmp_path)) as store:
        audit = read_allocation_audit(store)
    assert [audit.marked_slots_in_page(page) for page in range(3)] == [2, 0, 1]
    assert audit.marked_slots_in_page(-1) is None
    assert audit.marked_slots_in_page(3) is None
    assert audit.count_span_marks(0, SLOT_SIZE * 2) == (2, 2, 0)
    assert audit.count_span_marks(6 * SLOT_SIZE, SLOT_SIZE * 2) == (2, 0, 2)
    assert audit.count_span_marks(23 * SLOT_SIZE, SLOT_SIZE + 1) is None


def test_compare_checks_every_slot_in_each_bit_order(tmp_path):
    with HxStoreFile(write_store(tmp_path)) as store:
        audit = read_allocation_audit(store)
    assert audit.compare_spans([
        ("slot", 0, SLOT_SIZE * 2),
        ("slot", 6 * SLOT_SIZE, SLOT_SIZE * 2),
        ("blob", 23 * SLOT_SIZE, SLOT_SIZE),
        ("blob", 23 * SLOT_SIZE, SLOT_SIZE + 1),
    ]) == {("slot", True, False): 1, ("slot", False, True): 1, ("blob", True, False): 1}
