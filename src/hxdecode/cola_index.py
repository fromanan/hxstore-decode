"""Inventory observed Cola index structures without following inferred pointers."""

from collections import Counter, defaultdict
from dataclasses import dataclass
import struct
from typing import Iterator

from hxdecode.constants import DATA_PAGE_TYPE, PAGE_SIZE, SLOT_HEADER_SIZE, SLOT_SIZE
from hxdecode.parser import HxStoreFile, PageType


_ENTRY = struct.Struct("<IIIII")
_HEADER = struct.Struct("<Q8sIIII")
_LEVEL_HINTS = frozenset(range(1, 6))


@dataclass(frozen=True, slots=True)
class IndexEntry:
    key: int
    entry_type: int
    size_word_a: int
    size_word_b: int
    tail_word: int


@dataclass(frozen=True, slots=True)
class IndexNode:
    file_offset: int
    page_type: PageType
    node_id: int
    level_hint: int
    entries: tuple[IndexEntry, ...]

    @property
    def keys_nondecreasing(self) -> bool:
        return all(first.key <= second.key for first, second in zip(self.entries, self.entries[1:]))


def _iter_index_slots(store: HxStoreFile) -> Iterator[tuple[str, IndexNode | None]]:
    store_id = store.secondary_store_id
    if store_id == bytes(8):
        return

    for page_number, page_type in store.iter_pages():
        if page_type == PageType.HEADER:
            continue
        page = store.page_data(page_number)
        for slot_offset in range(0, PAGE_SIZE, SLOT_SIZE):
            _, identifier, node_id, slot_size, entry_end, level = _HEADER.unpack_from(page, slot_offset)
            if identifier != store_id:
                continue
            if (
                node_id == 0
                or slot_size != SLOT_SIZE
                or not SLOT_HEADER_SIZE <= entry_end <= SLOT_SIZE
                or (entry_end - SLOT_HEADER_SIZE) % _ENTRY.size
            ):
                yield "invalid_header", None
                continue
            if level not in _LEVEL_HINTS:
                if level == 0 and entry_end == SLOT_HEADER_SIZE:
                    tail = page[slot_offset + SLOT_HEADER_SIZE:slot_offset + SLOT_SIZE]
                    entries = tuple(IndexEntry(*entry) for entry in _ENTRY.iter_unpack(tail) if any(entry))
                    if (len(entries) in (2, 3) and not any(tail[len(entries) * _ENTRY.size:])
                            and all(entry.entry_type == DATA_PAGE_TYPE and entry.key > 0
                                    and entry.size_word_a > 40 and entry.size_word_b > 0
                                    and entry.tail_word == 0 for entry in entries)):
                        yield "level_zero_tail", IndexNode(
                            page_number * PAGE_SIZE + slot_offset, page_type, node_id, level, entries,
                        )
                        continue
                yield "unsupported_level_hint", None
                continue

            entries = tuple(
                IndexEntry(*_ENTRY.unpack_from(page, slot_offset + position))
                for position in range(SLOT_HEADER_SIZE, entry_end, _ENTRY.size)
            )
            if any(entry.entry_type != DATA_PAGE_TYPE for entry in entries):
                yield "unsupported_entry_type", None
                continue
            yield "decoded", IndexNode(page_number * PAGE_SIZE + slot_offset, page_type, node_id, level, entries)


def iter_index_nodes(store: HxStoreFile) -> Iterator[IndexNode]:
    """Yield recognized nodes from all pages, retaining offsets and raw entry words."""
    for status, node in _iter_index_slots(store):
        if status == "decoded" and node is not None:
            yield node


def iter_level_zero_index_tails(store: HxStoreFile) -> Iterator[IndexNode]:
    """Yield structurally recognized entries outside the declared level-zero node."""
    for status, node in _iter_index_slots(store):
        if status == "level_zero_tail" and node is not None:
            yield node


def audit_index(store: HxStoreFile) -> dict[str, int]:
    """Count structural outcomes without reporting keys or identifiers."""
    counts: Counter[str] = Counter()
    node_ids: Counter[int] = Counter()
    node_variants = defaultdict(set)
    for status, node in _iter_index_slots(store):
        counts["secondary_slots"] += 1
        counts[status] += 1
        if status == "level_zero_tail" and node is not None:
            counts["level_zero_tail_entries"] += len(node.entries)
            continue
        if node is None:
            continue
        node_ids[node.node_id] += 1
        node_variants[node.node_id].add((node.level_hint, node.entries))
        counts[f"decoded_on_{node.page_type.value}_pages"] += 1
        counts[f"level_hint_{node.level_hint}"] += 1
        counts["entries"] += len(node.entries)
        counts["nodes_with_nonmonotonic_keys"] += not node.keys_nondecreasing
        counts["entries_with_nonzero_tail"] += sum(entry.tail_word != 0 for entry in node.entries)
    counts["repeated_node_id_groups"] = sum(count > 1 for count in node_ids.values())
    counts["repeated_node_id_identical_groups"] = sum(
        count > 1 and len(node_variants[node_id]) == 1 for node_id, count in node_ids.items()
    )
    counts["repeated_node_id_variant_groups"] = sum(len(variants) > 1 for variants in node_variants.values())
    return dict(counts)
