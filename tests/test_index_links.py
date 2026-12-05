from hxdecode.cola_index import IndexEntry, IndexNode
from hxdecode.index_links import IndexTarget, iter_verified_index_links
from hxdecode.parser import PageType


def node(key, length, item):
    return IndexNode(4096, PageType.INDEX, 21, 2, (IndexEntry(key, 8, length, item, 0),))


def test_corroborates_exact_slot_address_size_and_embedded_id():
    target = IndexTarget(5120, "record_slot", 100, 17)
    link, = iter_verified_index_links([node(10, 140, 17)], [target])
    assert link.target == target and link.verification == "address_size_and_record_id"
    assert not list(iter_verified_index_links([node(10, 140, 22)], [target]))
    assert not list(iter_verified_index_links([node(10, 139, 17)], [target]))


def test_indexed_slot_read_checks_complete_span_and_record_identity(monkeypatch):
    from types import SimpleNamespace
    from hxdecode import index_links

    header = SimpleNamespace(size_a=12, size_b=16)
    record = SimpleNamespace(slot_header=header, raw_data=bytes(8) + (0x10013).to_bytes(4, "little"))
    store = SimpleNamespace(file_size=8192, read_slot_header=lambda *_: header, read_record=lambda *_: record)
    monkeypatch.setattr(index_links, "decode_store_record", lambda *_: (17, b"prefix", "length_mismatch"))
    read = index_links.read_indexed_slot_evidence
    result = read(store, 5120, 52, 17)
    assert result.record_format == 0x10013 and result.decode_status == "length_mismatch"
    assert result.declared_payload_bytes == 8 and result.failure_reason is not None
    assert read(store, 5120, 52, 18) is None
    assert read(store, 5120, 53, 17) is None
    assert read(store, 8192, 52, 17) is None


def test_blob_without_embedded_id_has_weaker_evidence():
    target = IndexTarget(5120, "blob", 100, None)
    link, = iter_verified_index_links([node(10, 140, 17)], [target])
    assert link.index_record_id == 17 and link.verification == "address_and_size"
    assert not list(iter_verified_index_links([node(10, 140, 0)], [target]))


def test_rejects_conflicting_targets_at_same_address():
    left = IndexTarget(5120, "blob", 100, None)
    right = IndexTarget(5120, "record_slot", 100, 17)
    assert not list(iter_verified_index_links([node(10, 140, 17)], [left, right]))


def test_alternate_requires_exact_size_and_a_unique_embedded_record_id():
    from hxdecode.index_links import iter_index_alternate_targets

    entries = (
        IndexEntry(10, 8, 140, 17, 0),
        IndexEntry(11, 8, 140, 17, 0),
        IndexEntry(12, 8, 139, 17, 0),
    )
    source = IndexNode(4096, PageType.INDEX, 21, 2, entries)
    target = IndexTarget(5120, "record_slot", 100, 17)
    links = list(iter_verified_index_links([source], [target]))
    [alternate] = iter_index_alternate_targets([source], links)
    assert alternate.entry_number == 1 and alternate.witness.target == target
    untyped = IndexTarget(5120, "blob", 100, None)
    assert not list(iter_index_alternate_targets(
        [source], iter_verified_index_links([source], [untyped])
    ))
    conflicting = IndexTarget(5632, "record_slot", 100, 17)
    assert not list(iter_index_alternate_targets(
        [source], iter_verified_index_links([source], [target, conflicting])
    ))


def test_index_check_distinguishes_failed_corroboration_criteria():
    from hxdecode.index_links import IndexRejection, iter_index_entry_checks

    target = IndexTarget(10 * 512, "blob", 100, 17)
    conflicting = IndexTarget(10 * 512, "record_slot", 100, 17)
    for entry, targets, reason in (
        (node(11, 140, 17), [target], "address_not_decoded"),
        (node(10, 140, 17), [target, conflicting], "conflicting_targets"),
        (node(10, 139, 17), [target], "compressed_size_mismatch"),
        (node(10, 140, 0), [target], "missing_index_record_id"),
        (node(10, 140, 22), [target], "record_id_mismatch"),
    ):
        rejected, = iter_index_entry_checks([entry], targets)
        assert isinstance(rejected, IndexRejection)
        assert rejected.reason == reason


def test_index_candidates_require_a_unique_decoded_location():
    from hxdecode.index_links import iter_index_target_candidates

    source = node(10, 140, 17)
    rejected = {(source.file_offset, 0)}
    alternate = IndexTarget(5632, "blob", 100, 17)
    collision = IndexTarget(6144, "record_slot", 100, 17)
    [unique] = iter_index_target_candidates([source], rejected, [alternate, alternate])
    assert unique.candidate_count == 1 and unique.unique_alternate == alternate
    [ambiguous] = iter_index_target_candidates([source], rejected, [alternate, collision])
    assert ambiguous.candidate_count == 2 and ambiguous.unique_alternate is None
    assert not list(iter_index_target_candidates([source], set(), [alternate]))
