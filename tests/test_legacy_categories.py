import struct

from hxdecode.legacy_categories import LegacyCategory, decode_legacy_category


def test_legacy_category_requires_repeated_id_and_bounded_label():
    name = "Fixture".encode("utf-16-le")
    material = bytearray(118 + len(name) + 68)
    material[:12] = bytes.fromhex("d00d00000100000001000000")
    struct.pack_into("<I", material, 12, 42)
    struct.pack_into("<I", material, 72, len(name))
    struct.pack_into("<I", material, 108, 42)
    material[112:118] = b"123456"
    material[118:118 + len(name)] = name
    assert decode_legacy_category(bytes(material)) == LegacyCategory(42, "Fixture", b"123456")
    assert decode_legacy_category(bytes(material[:-1])) is None
    struct.pack_into("<I", material, 108, 43)
    assert decode_legacy_category(bytes(material)) is None
