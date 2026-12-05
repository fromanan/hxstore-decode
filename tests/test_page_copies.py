from hxdecode.constants import PAGE_SIZE
from hxdecode.page_copies import iter_repeated_page_runs


def test_groups_only_contiguous_exact_copies():
    first, second, isolated = (bytes([value]) * PAGE_SIZE for value in (1, 2, 3))
    pages = [(20, first), (3, first), (21, second), (4, second), (7, isolated), (22, isolated)]
    assert list(iter_repeated_page_runs(pages)) == [(3, 20, 2)]


def test_excludes_ambiguous_zero_and_incomplete_pages():
    shared = b"x" * PAGE_SIZE
    zero = bytes(PAGE_SIZE)
    pages = [(1, shared), (5, shared), (9, shared), (2, zero), (6, zero), (3, b"x"), (7, b"x")]
    assert list(iter_repeated_page_runs(pages)) == []
