from struct import pack_into

from hxdecode.constants import HXSTORE_MAGIC, PAGE_SIZE
from hxdecode.page_copies import (
    SparseCellDifferences, SparseCellLayout, compare_sparse_cell_arrays, header_sparse_array_pages,
    inspect_sparse_cells, iter_repeated_page_runs, sparse_cell_differences,
)
from hxdecode.parser import HxStoreFile


def test_groups_only_contiguous_exact_copies():
    first, second, isolated = (bytes([value]) * PAGE_SIZE for value in (1, 2, 3))
    pages = [(20, first), (3, first), (21, second), (4, second), (7, isolated), (22, isolated)]
    assert list(iter_repeated_page_runs(pages)) == [(3, 20, 2)]


def test_excludes_ambiguous_zero_and_incomplete_pages():
    shared = b"x" * PAGE_SIZE
    zero = bytes(PAGE_SIZE)
    pages = [(1, shared), (5, shared), (9, shared), (2, zero), (6, zero), (3, b"x"), (7, b"x")]
    assert list(iter_repeated_page_runs(pages)) == []


def test_sparse_cell_phase_and_counts():
    cells = [value.to_bytes(4, "little") + b"\x07" for value in range(1, 33)]
    cells.insert(16, bytes(5))
    payload = b"xx" + b"".join(cells) + b"zzz"
    assert inspect_sparse_cells(payload) == SparseCellLayout(2, 32, 1)
    assert inspect_sparse_cells(payload.replace(cells[0], cells[1])) is None
    assert inspect_sparse_cells(payload.replace(cells[0], cells[0][:4] + b"\0")) is None


def test_compare_sparse_arrays_requires_equal_occupancy_and_trailing_bytes():
    first = b"".join(value.to_bytes(4, "little") + b"\x07" for value in range(1, 33)) + bytes(5)
    second = b"\x21" + first[1:]
    assert compare_sparse_cell_arrays(first, second) == (SparseCellLayout(0, 32, 1), 1)
    assert compare_sparse_cell_arrays(first, second[:4] + b"\x08" + second[5:]) is None
    assert compare_sparse_cell_arrays(first, second[5:] + second[:5]) is None


def test_array_differences_distinguish_movement_from_replacement():
    first = b"\x01\0\0\0\x10\x02\0\0\0\x20\x03\0\0\0\x30"
    second = b"\x04\0\0\0\x10\x03\0\0\0\x31\x02\0\0\0\x20"
    assert sparse_cell_differences(first, second) == SparseCellDifferences(1, 1, 2, 1)


def test_bounded_header_array_pointers(tmp_path):
    data = bytearray(161 * PAGE_SIZE)
    data[:len(HXSTORE_MAGIC)] = HXSTORE_MAGIC
    pack_into("<Q", data, 0x58, PAGE_SIZE)
    pack_into("<Q", data, 0x78, 81 * PAGE_SIZE)
    path = tmp_path / "HxStore.hxd"
    path.write_bytes(data)
    with HxStoreFile(path) as store:
        assert header_sparse_array_pages(store) == (1, 81, 80)
    path.write_bytes(data[:-1])
    with HxStoreFile(path) as store:
        assert header_sparse_array_pages(store) is None
    data[0x60] = 1
    path.write_bytes(data)
    with HxStoreFile(path) as store:
        assert header_sparse_array_pages(store) is None
