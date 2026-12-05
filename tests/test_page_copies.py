from hxdecode.constants import PAGE_SIZE
from hxdecode.page_copies import SparseCellLayout, compare_sparse_cell_arrays, inspect_sparse_cells, iter_repeated_page_runs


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
