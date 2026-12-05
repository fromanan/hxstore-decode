import struct

from hxdecode.hfl import HflFrame, iter_hfl_frames


def test_hfl_frames_require_successor_and_recover_after_a_gap():
    def frame(payload, size=None):
        return struct.pack("<I", size if size is not None else 32 + len(payload)) + (
            bytes(24) + b"\xde\xad\xbe\xef" + payload
        )

    first = frame(b"payload\xde\xad\xbe\xef")
    bad = frame(b"bad", size=1)
    recovered = frame(b"valid")
    final = frame(b"unverified")
    assert list(iter_hfl_frames(first + bad + recovered + final)) == [
        HflFrame(0, len(first)),
        HflFrame(len(first) + len(bad), len(recovered)),
    ]
    assert list(iter_hfl_frames(first)) == []


def test_hfl_payload_validates_repeated_length_and_complete_lz4():
    from hxdecode.hfl import decode_hfl_payload

    payload = b"fixture"
    compressed = bytes([len(payload) << 4]) + payload
    size = 40 + len(compressed)
    header = struct.pack("<7I", size, 40 + len(payload), 0, 0, 2, 40 + len(payload), 2)
    data = header + b"\xde\xad\xbe\xef" + struct.pack("<2I", 0, 40) + compressed
    frame = HflFrame(0, size)
    assert decode_hfl_payload(data, frame) == payload
    assert decode_hfl_payload(data[:-1], frame) is None
    assert decode_hfl_payload(data[:20] + bytes(4) + data[24:], frame) is None


def test_hfl_decoded_iterator_checks_tail_at_a_verified_boundary():
    from hxdecode.hfl import iter_decoded_hfl_frames

    payload = b"fixture"
    expanded = 40 + len(payload)
    size = expanded + 1
    frame = (
        struct.pack("<7I", size, expanded, 0, 0, 2, expanded, 2)
        + b"\xde\xad\xbe\xef" + struct.pack("<2I", 0, 40)
        + bytes([len(payload) << 4]) + payload
    )
    assert list(iter_decoded_hfl_frames(frame * 2 + b"trailer")) == [
        (HflFrame(0, size), payload),
        (HflFrame(size, size), payload),
    ]
    assert list(iter_decoded_hfl_frames(frame + frame[:-1])) == [
        (HflFrame(0, size), payload),
    ]


def test_hfl_record_lengths_must_consume_the_entire_payload():
    from hxdecode.hfl import HflRecord, iter_hfl_records

    first = bytes(32) + struct.pack("<HH", 40, 40) + bytes(4)
    second = bytes(32) + struct.pack("<HH", 48, 40) + bytes(12)
    assert list(iter_hfl_records(first + second)) == [
        HflRecord(0, 40), HflRecord(40, 48),
    ]
    assert list(iter_hfl_records(first + second[:-1])) == []
    assert list(iter_hfl_records(first + second + b"x")) == []


def test_hfl_record_exposes_raw_header_and_bounded_body():
    from hxdecode.hfl import HflRecordHeader, iter_hfl_records

    identifier = bytes(range(16))
    payload = struct.pack("<16sQIIHHI", identifier, 12000, 7, 11, 48, 40, 13) + b"12345678"
    record, = iter_hfl_records(payload)
    assert record.header(payload) == HflRecordHeader(identifier, 12000, 7, 11, 13)
    assert record.body(payload) == b"12345678"
    assert repr(identifier) not in repr(record.header(payload))


def test_hfl_attachment_hits_must_stay_inside_validated_record():
    from hxdecode.hfl import iter_hfl_attachment_id_hits, iter_hfl_records

    token = bytes(range(1, 73))
    other = token[:-1] + b"x"

    def record(payload):
        return bytes(32) + struct.pack("<HHI", 40 + len(payload), 40, 0) + payload

    payload = record(token + other) + record(token[:32]) + record(token[32:])
    records = list(iter_hfl_records(payload))
    assert list(iter_hfl_attachment_id_hits(payload, records, {token}, {token[:16]})) == [(0, 40, token)]


def test_hfl_attachment_descriptor_size_checks_layout_and_marker():
    from hxdecode.hfl import decode_hfl_attachment_descriptor_size, iter_hfl_records

    body = bytearray(192)
    identifier_position = 44
    field = identifier_position + 131
    body[field - 2:field + 6] = b"\x00\x16" + struct.pack("<I", 15100) + bytes(2)
    payload = struct.pack("<16sQIIHHI", bytes(16), 0, 7524, 15, 232, 40, 17104982) + body
    record, = iter_hfl_records(payload)
    assert decode_hfl_attachment_descriptor_size(payload, record, 40 + identifier_position) == 15100
    assert decode_hfl_attachment_descriptor_size(payload, record, 41 + identifier_position) is None
    bad = bytearray(payload)
    bad[40 + field - 1] = 0
    assert decode_hfl_attachment_descriptor_size(bad, record, 40 + identifier_position) is None


def test_hfl_message_ids_exclude_attachment_prefixes_and_unknown_layouts():
    from hxdecode.hfl import iter_hfl_message_id_hits, iter_hfl_records

    item = bytes(range(1, 52))

    def record(suffix, subtype=327947):
        body = bytes(18) + item + suffix
        body = body.ljust(96, b"\0")
        return struct.pack("<16sQIIHHI", bytes(16), 0, 0, 6, 136, 40, subtype) + body

    first = record(b"\0")
    attachment = record(b"\x01\x12\x00\x10\x00" + bytes(16))
    unknown = record(b"\0", subtype=1)
    payload = first + attachment + unknown
    assert list(iter_hfl_message_id_hits(payload, list(iter_hfl_records(payload)), {item}, {item[:16]})) == [
        (0, 58, item),
    ]


def test_hfl_category_pairs_require_the_entire_pair_inside_a_record_for_ownership():
    from hxdecode.hfl import HflRecord, iter_hfl_category_id_hits
    from hxdecode.omc_categories import OmcCategory

    category = OmcCategory("0000000000000123", "Example", 0)
    value = int(category.category_id, 16)
    pair = value.to_bytes(8, "little") + bytes(36) + value.to_bytes(8, "big")
    record = HflRecord(0, 100)
    payload = bytes(42) + pair + bytes(6) + pair
    assert list(iter_hfl_category_id_hits(payload, [record], [category])) == [
        (category.category_id, 42, record),
        (category.category_id, 100, None),
    ]
    assert list(iter_hfl_category_id_hits(payload, [HflRecord(0, 92)], [category]))[0][2] is None
