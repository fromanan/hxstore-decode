import struct

from hxdecode.cola_index import audit_index, iter_index_nodes, iter_level_zero_index_tails
from hxdecode.constants import HXSTORE_MAGIC, PAGE_SIZE, SLOT_HEADER_SIZE, SLOT_SIZE
from hxdecode.parser import HxStoreFile, PageType


SECONDARY = b"INDX0001"


def node(identifier, entries, *, level=2, end=None):
    end = SLOT_HEADER_SIZE + 20 * len(entries) if end is None else end
    header = struct.pack("<Q8sIIII", 0, SECONDARY, identifier, SLOT_SIZE, end, level)
    return (header + b"".join(struct.pack("<IIIII", *entry) for entry in entries)).ljust(SLOT_SIZE, b"\0")


def write_store(tmp_path, pages):
    primary = (bytes(8) + b"DATA0001" + struct.pack("<I", 8)).ljust(SLOT_SIZE, b"\0")
    data_page = (primary + node(1, [(10, 8, 32, 32, 0)])).ljust(PAGE_SIZE, b"\0")
    path = tmp_path / "HxStore.hxd"
    path.write_bytes(HXSTORE_MAGIC.ljust(PAGE_SIZE, b"\0") + data_page + b"".join(
        page.ljust(PAGE_SIZE, b"\0") for page in pages
    ))
    return HxStoreFile(path)


def test_decodes_mixed_page_placements_and_retains_raw_tail(tmp_path):
    index_page = node(1, [(10, 8, 1, 2, 3), (5, 8, 3, 4, 0)])
    blob_page = bytes(SLOT_SIZE) + node(2, [(40, 8, 3, 2, 0)])
    with write_store(tmp_path, [index_page, blob_page]) as store:
        nodes = list(iter_index_nodes(store))
        counts = audit_index(store)
    assert [node.page_type for node in nodes] == [PageType.DATA, PageType.INDEX, PageType.BLOB]
    assert [node.file_offset for node in nodes] == [PAGE_SIZE + SLOT_SIZE, 2 * PAGE_SIZE, 3 * PAGE_SIZE + SLOT_SIZE]
    assert not nodes[1].keys_nondecreasing
    assert nodes[1].entries[0].tail_word == 3
    assert counts["repeated_node_id_groups"] == 1
    assert counts["repeated_node_id_variant_groups"] == 1
    assert counts["repeated_node_id_identical_groups"] == 0
    assert counts["entries_with_nonzero_tail"] == 1


def test_rejects_invalid_slots_and_keeps_following_valid_node(tmp_path):
    malformed = node(2, [], end=SLOT_SIZE + 20)
    unknown_level = node(3, [], level=6)
    unknown_entry = node(4, [(1, 7, 1, 1, 0)])
    final = node(5, [], level=1)
    with write_store(tmp_path, [malformed + unknown_level + unknown_entry + final]) as store:
        nodes = list(iter_index_nodes(store))
        counts = audit_index(store)
    assert [node.node_id for node in nodes] == [1, 5]
    assert counts["invalid_header"] == 1
    assert counts["unsupported_level_hint"] == 1
    assert counts["unsupported_entry_type"] == 1



def test_distinguishes_exact_duplicate_node_instances(tmp_path):
    copy = node(1, [(10, 8, 32, 32, 0)])
    with write_store(tmp_path, [copy]) as store:
        counts = audit_index(store)
    assert counts["repeated_node_id_groups"] == 1
    assert counts["repeated_node_id_variant_groups"] == 0
    assert counts["repeated_node_id_identical_groups"] == 1


def test_level_zero_tail_does_not_become_a_declared_index_node(tmp_path):
    entries = [(10, 8, 140, 17, 0), (11, 8, 120, 18, 0)]
    tail = node(2, entries, level=0, end=SLOT_HEADER_SIZE)
    damaged = node(3, [*entries, (0, 0, 0, 0, 1)], level=0, end=SLOT_HEADER_SIZE)
    with write_store(tmp_path, [tail + damaged]) as store:
        [found] = iter_level_zero_index_tails(store)
        assert found.node_id == 2 and len(found.entries) == 2
        assert [entry.node_id for entry in iter_index_nodes(store)] == [1]
        assert audit_index(store)["level_zero_tail_entries"] == 2
