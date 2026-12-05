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
