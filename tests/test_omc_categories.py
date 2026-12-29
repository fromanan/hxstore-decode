from hxdecode.omc_categories import decode_omc_categories, read_omc_category_catalogs


HEADER = bytes.fromhex("03016a000001454945c2")
END = bytes.fromhex("010101")
NEXT = bytes.fromhex("01014945c2")


def entry(identifier, label, color):
    return bytes([color]) + bytes.fromhex("014703") + identifier + bytes.fromhex("00014603") + label.encode() + b"\0"


def test_preserves_ids_names_and_numeric_color():
    payload = (
        HEADER + entry(b"0000000000000001", "First", 4)
        + NEXT + entry(b"0000000000000002", "Second café", 9) + END
    )
    result = decode_omc_categories(payload)
    assert [(r.category_id, r.name, r.color_code) for r in result] == [
        ("0000000000000001", "First", 4),
        ("0000000000000002", "Second café", 9),
    ]


def test_rejects_truncation_trailing_bytes_and_duplicate_ids():
    row = entry(b"0000000000000001", "First", 4)
    assert not decode_omc_categories(HEADER + row + END[:-1])
    assert not decode_omc_categories(HEADER + row + END + b"garbage")
    assert not decode_omc_categories(HEADER + row + NEXT + row + END)


def test_reads_only_profile_local_catalog(tmp_path):
    mail = tmp_path / "Omc" / "fixture"
    mail.mkdir(parents=True)
    (mail / "category.cfg").write_bytes(HEADER + entry(b"0000000000000001", "First", 4) + END)
    path, category = next(read_omc_category_catalogs(tmp_path))
    assert path == "Omc/fixture/category.cfg" and category.name == "First"


def test_hxstore_label_requires_both_id_witnesses_and_unique_match():
    from hxdecode.omc_categories import OmcCategory, corroborate_hxstore_category_label

    category = OmcCategory("0000000000000027", "Fixture", 0)
    label = category.name.encode("utf-16-le")
    record = bytearray(160)
    start = 130
    record[start:start + len(label)] = label
    first = start - len(label) - 57
    second = start - len(label) - 13
    record[first:first + 8] = (0x27).to_bytes(8, "little")
    assert corroborate_hxstore_category_label(record, category) is None
    record[second:second + 8] = (0x27).to_bytes(8, "big")
    assert corroborate_hxstore_category_label(record, category) == start
    assert corroborate_hxstore_category_label(record + record, category) is None


def test_id_pair_locator_requires_both_words_and_exact_spacing():
    from hxdecode.omc_categories import OmcCategory, iter_omc_category_id_pairs

    category = OmcCategory("0000000000000012", "Fixture", 0)
    left = (0x12).to_bytes(8, "little")
    right = (0x12).to_bytes(8, "big")
    paired = left + b"x" * 36 + right
    malformed = left + b"x" * 37 + right
    assert list(iter_omc_category_id_pairs(b"x" + paired + malformed, [category])) == [
        (category.category_id, 1),
    ]


def test_decodes_length_framed_hxstore_category_without_companion_catalog():
    from hxdecode.omc_categories import (
        HxStoreCategoryCatalogEntry, OmcCategory, audit_omc_category_tokens, decode_hxstore_category_catalog_reference,
        iter_hxstore_category_catalog_entries,
    )

    name = "Fixture category"
    label = name.encode("utf-16-le")
    size = len(label)
    entry = bytearray(57 + size)
    entry[:8] = (0x12).to_bytes(8, "little")
    entry[12:16] = (size + 5).to_bytes(4, "little")
    entry[16:19] = (size + 2).to_bytes(3, "little")
    entry[19:24] = bytes.fromhex("8000000000")
    entry[24:26] = (size + 5).to_bytes(2, "little")
    entry[26:33] = bytes.fromhex("00800000000008")
    entry[44:52] = (0x12).to_bytes(8, "big")
    # Also verify the repeated marker doesn't create a second entry.
    prefix = b"\x06\x00\x00\x00"
    framed = prefix + entry + label + b"\0\0"
    assert list(iter_hxstore_category_catalog_entries(framed)) == [
        HxStoreCategoryCatalogEntry("0000000000000012", name, len(prefix), len(prefix) + len(entry))
    ]
    assert list(iter_hxstore_category_catalog_entries(framed[:-2])) == []
    isolated_pair = entry[:52]
    counts = audit_omc_category_tokens(
        [("blob", None, framed + isolated_pair)],
        [OmcCategory("0000000000000012", name, 0)],
    )
    assert counts["blob", "pair_payloads_with_catalog"] == 1
    assert counts["blob", "pair_observations"] == 2
    assert counts["blob", "pairs_in_catalog_entries"] == 1
    assert counts["blob", "pairs_outside_catalog_entries"] == 1
    assert counts["blob", "distinct_noncatalog_category_ids"] == 1
    header = bytearray(prefix + bytes(60))
    for offset in (39, 59):
        header[offset:offset + 4] = (91).to_bytes(4, "little")
    assert decode_hxstore_category_catalog_reference(header + entry + label + b"\0\0") == 91
    assert decode_hxstore_category_catalog_reference(header) is None
    header[59] = 90
    assert decode_hxstore_category_catalog_reference(header + entry + label + b"\0\0") is None
    entry[51] = 0x13
    assert list(iter_hxstore_category_catalog_entries(prefix + entry + label + b"\0\0")) == []


def test_category_pair_mailbox_guid_requires_framed_adjacent_value():
    from hxdecode.omc_categories import OmcCategory, audit_omc_category_tokens, decode_hxstore_category_pair_mailbox_guid

    guid = b"01234567-89ab-cdef-0123-456789abcdef"
    pair = bytes.fromhex(
        "010000000000000003000303007e0000000000800800400000000003000000000000000000000000000000000000000000000001"
    )
    payload = b"prefix" + pair + bytes.fromhex("00032400") + guid
    assert decode_hxstore_category_pair_mailbox_guid(payload, 6) == guid.decode()
    assert decode_hxstore_category_pair_mailbox_guid(payload, 5) is None
    assert decode_hxstore_category_pair_mailbox_guid(payload[:-1], 6) is None
    counts = audit_omc_category_tokens(
        [("blob", 42, payload + pair), ("slot", 42, payload), ("slot", None, payload[:-1])],
        [OmcCategory("0000000000000001", "Fixture", 0)],
    )
    assert counts["blob", "id_pair"] == 1
    assert counts["blob", "pair_observations"] == 2
    assert counts["blob", "pairs_with_mailbox_guid"] == 1
    assert counts["slot", "pairs_with_mailbox_guid"] == 1
    assert counts["blob", "noncatalog_pairs_with_mailbox_guid"] == 1
    assert counts["slot", "noncatalog_pairs_with_mailbox_guid"] == 1
    assert counts["slot", "pairs_outside_catalog_entries"] == 2
    assert counts["slot", "distinct_noncatalog_category_ids"] == 1
    assert counts["blob", "distinct_pair_record_ids"] == 1
    assert counts["all", "distinct_pair_record_ids"] == 1
    assert counts["slot", "pair_payloads_without_record_id"] == 1



def test_repeated_category_regions_require_both_complete_identical_windows():
    from hxdecode.omc_categories import _HXSTORE_MAILBOX_PAIR_FIELDS, iter_repeated_category_pair_regions

    guid = b"01234567-89ab-cdef-0123-456789abcdef"
    category_id = "0000000000000001"
    value = (1).to_bytes(8, "little")
    pair = value + _HXSTORE_MAILBOX_PAIR_FIELDS + value[::-1] + b"\x00\x03\x24\x00" + guid
    block = b"x" * 1196 + pair + b"y" * 104
    payload = block + b"z" + block
    pairs = [(category_id, 1196), (category_id, 2589)]
    assert list(iter_repeated_category_pair_regions(payload, pairs)) == [
        (category_id, guid.decode(), 1196, 2589, 0, 1392),
    ]
    assert not list(iter_repeated_category_pair_regions(payload[:-1], pairs))
    assert not list(iter_repeated_category_pair_regions(payload, pairs[:1]))
    assert not list(iter_repeated_category_pair_regions(payload[:-1] + b"x", pairs))


def test_category_token_audit_distinguishes_words_from_pairs():
    from hxdecode.omc_categories import OmcCategory, audit_omc_category_tokens

    category = OmcCategory("0000000000001234", "Fixture", 0)
    word = int(category.category_id, 16)
    le, be = word.to_bytes(8, "little"), word.to_bytes(8, "big")
    paired = le + b"x" * 36 + be
    counts = audit_omc_category_tokens(
        [("mail", 1, le), ("mail", 2, b"other"), ("other", 3, le + b"x" * 8 + paired)],
        [category],
    )
    assert counts["mail", "payloads"] == 2
    assert counts["mail", "id_word"] == 1
    assert counts["mail", "id_pair"] == 0
    assert counts["other", "id_pair"] == 1


def test_prefix_one_category_context_keeps_distinct_words_in_the_same_layout():
    from hxdecode.omc_categories import OmcCategory, audit_omc_category_tokens, decode_prefix_one_category_context

    payload = bytearray(1304)
    payload[0] = 1
    local_id = 101
    for at in (39, 59, 67, 1227, 1243, 1284):
        payload[at:at + 4] = local_id.to_bytes(4, "little")
    payload[1252:1260] = (8).to_bytes(8, "little")
    payload[1296:1304] = (19).to_bytes(8, "big")
    assert decode_prefix_one_category_context(payload, local_id) == ("0000000000000008", "0000000000000013")
    categories = [OmcCategory("0000000000000008", "Fixture", 0)]
    payload[1296:1304] = (8).to_bytes(8, "big")
    valid = bytes(payload)
    payload[1284] = 0
    assert decode_prefix_one_category_context(payload, local_id) is None
    counts = audit_omc_category_tokens([("slot", local_id, valid), ("slot", local_id, bytes(payload))], categories)
    assert counts["slot", "pairs_outside_catalog_entries"] == 2
    assert counts["slot", "noncatalog_pairs_in_repeated_id_context"] == 1
