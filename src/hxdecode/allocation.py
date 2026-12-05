"""Validate the slot-allocation population in a read-only HxStore snapshot."""

from collections import Counter
from dataclasses import dataclass, field

from hxdecode.constants import PAGE_SIZE, SLOT_SIZE, SLOTS_PER_PAGE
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
    _bitmap: bytes = field(repr=False)

    @property
    def population_delta(self) -> int:
        return self.summary.allocated_slots - self.header_slots
    def marked_slots_in_page(self, page: int) -> int | None:
        """Count marks on a complete page independently of bitmap bit order."""
        if self.population_delta or not 0 <= page < self.summary.physical_slots // SLOTS_PER_PAGE:
            return None
        return self._bitmap[page].bit_count()

    def count_span_marks(self, offset: int, length: int) -> tuple[int, int, int] | None:
        """Return the slot count and marked populations in both candidate bit orders."""
        if self.population_delta or offset < 0 or offset % SLOT_SIZE or length <= 0:
            return None
        start = offset // SLOT_SIZE
        end = (offset + length + SLOT_SIZE - 1) // SLOT_SIZE
        if end > self.summary.physical_slots:
            return None
        lsb = msb = 0
        for slot in range(start, end):
            byte = self._bitmap[slot // 8]
            shift = slot % 8
            lsb += bool(byte & (1 << shift))
            msb += bool(byte & (128 >> shift))
        return end - start, lsb, msb


    def compare_spans(self, spans) -> Counter[tuple[str, bool, bool]]:
        """Count whole spans marked in both candidate bit orders."""
        counts = Counter()
        if self.population_delta:
            return counts
        for kind, offset, length in spans:
            if offset < 0 or offset % SLOT_SIZE or length <= 0:
                continue
            end = (offset + length + SLOT_SIZE - 1) // SLOT_SIZE
            if end > self.summary.physical_slots:
                continue
            slots = range(offset // SLOT_SIZE, end)
            lsb = all(self._bitmap[slot // 8] & (1 << (slot % 8)) for slot in slots)
            msb = all(self._bitmap[slot // 8] & (128 >> (slot % 8)) for slot in slots)
            counts[kind, lsb, msb] += 1
        return counts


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
    return AllocationAudit(summary, logical_size // SLOT_SIZE, bitmap)
