"""Validate the slot-allocation population in a read-only HxStore snapshot."""

from dataclasses import dataclass

from hxdecode.constants import PAGE_SIZE, SLOT_SIZE
from hxdecode.parser import HxStoreFile


@dataclass(frozen=True, slots=True)
class AllocationSummary:
    bitmap_offset: int
    bitmap_bytes: int
    physical_slots: int
    allocated_slots: int

    @property
    def unmarked_slots(self) -> int:
        return self.physical_slots - self.allocated_slots


def read_allocation_summary(store: HxStoreFile) -> AllocationSummary | None:
    """Return aggregate counts only when the bitmap agrees with the header.

    Current snapshots expose a one-bit-per-512-byte-slot bitmap. Its population
    equals the logical file size divided by the slot size. This verifies the
    totals, but does not establish which record slots are active.
    """
    audit = read_allocation_audit(store)
    if audit is None or audit.population_delta:
        return None
    return audit.summary


@dataclass(frozen=True, slots=True)
class AllocationAudit:
    summary: AllocationSummary
    header_slots: int

    @property
    def population_delta(self) -> int:
        return self.summary.allocated_slots - self.header_slots


def read_allocation_audit(store: HxStoreFile) -> AllocationAudit | None:
    """Compare the bitmap population with the header for a bounded layout."""
    header = store.header
    offset = header.bitmap_offset
    logical_size = header.total_size
    if (
        store.file_size % SLOT_SIZE
        or offset < PAGE_SIZE
        or offset % PAGE_SIZE
        or not 0 < logical_size <= store.file_size
        or logical_size % SLOT_SIZE
    ):
        return None

    physical_slots = store.file_size // SLOT_SIZE
    bitmap_bytes = (physical_slots + 7) // 8
    if offset + bitmap_bytes > store.file_size:
        return None
    first_page = offset // PAGE_SIZE
    pages = (bitmap_bytes + PAGE_SIZE - 1) // PAGE_SIZE
    bitmap = b"".join(store.page_data(page) for page in range(first_page, first_page + pages))
    bitmap = bitmap[:bitmap_bytes]
    # Without independent bit-order evidence, accept a partial byte only
    # when its out-of-range positions are clear in either ordering.
    remaining = physical_slots % 8
    if remaining:
        mask = (1 << remaining) - 1
        if bitmap[-1] & ~(mask & (mask << (8 - remaining))):
            return None
    allocated_slots = sum(value.bit_count() for value in bitmap)
    summary = AllocationSummary(offset, bitmap_bytes, physical_slots, allocated_slots)
    return AllocationAudit(summary, logical_size // SLOT_SIZE)
