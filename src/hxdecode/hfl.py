"""Read structural frame boundaries in Outlook HFL companions."""

from dataclasses import dataclass, field
import struct
from collections.abc import Iterator

from hxdecode.decompress import _lz4_block_decompress_lenient



_MARKER = b"\xde\xad\xbe\xef"
_MARKER_OFFSET = 28
_MIN_FRAME_SIZE = _MARKER_OFFSET + len(_MARKER)


@dataclass(frozen=True, slots=True)
class HflFrame:
    offset: int
    size: int


def iter_hfl_frames(data: bytes) -> Iterator[HflFrame]:
    """Yield byte ranges whose declared length reaches another frame marker.

    Scan again after an invalid length to recover later framed regions.
    The last frame has no successor and requires other boundary evidence.
    """
    cursor = _MARKER_OFFSET
    while (marker := data.find(_MARKER, cursor)) != -1:
        start = marker - _MARKER_OFFSET
        size = struct.unpack_from("<I", data, start)[0]
        following = marker + size
        if size >= _MIN_FRAME_SIZE and data.startswith(_MARKER, following):
            yield HflFrame(start, size)
            cursor = following
        else:
            cursor = marker + len(_MARKER)


def decode_hfl_payload(data: bytes, frame: HflFrame) -> bytes | None:
    """Decode the observed LZ4 frame variant with a verified output length."""
    start, size = frame.offset, frame.size
    if start < 0 or size <= 40 or start + size > len(data):
        return None
    header = struct.unpack_from("<7I", data, start)
    declared, expanded, _, reserved, codec, repeated_size, repeated_codec = header
    if (
        declared != size or not 40 < expanded <= 65536 or expanded != repeated_size
        or reserved != 0 or codec != 2 or repeated_codec != codec
        or not data.startswith(_MARKER, start + _MARKER_OFFSET)
        or struct.unpack_from("<I", data, start + 36)[0] != 40
    ):
        return None
    compressed = data[start + 40:start + size]
    expected = expanded - 40
    decoded, consumed, error = _lz4_block_decompress_lenient(compressed, expected + 1)
    if error is None and consumed == len(compressed) and len(decoded) == expected:
        return decoded
    return None


def iter_decoded_hfl_frames(data: bytes) -> Iterator[tuple[HflFrame, bytes]]:
    """Yield validated payloads, including complete frames after verified boundaries."""
    following = None
    for frame in iter_hfl_frames(data):
        if following is not None and following < frame.offset:
            yield from _decode_hfl_frame_at(data, following, frame.offset)
        payload = decode_hfl_payload(data, frame)
        if payload is not None:
            yield frame, payload
        following = frame.offset + frame.size
    if following is not None:
        yield from _decode_hfl_frame_at(data, following, len(data))


def _decode_hfl_frame_at(data: bytes, start: int, limit: int) -> Iterator[tuple[HflFrame, bytes]]:
    if start + 40 >= limit:
        return
    size = struct.unpack_from("<I", data, start)[0]
    if start + size > limit:
        return
    frame = HflFrame(start, size)
    payload = decode_hfl_payload(data, frame)
    if payload is not None:
        yield frame, payload


@dataclass(frozen=True, slots=True)
class HflRecord:
    offset: int
    size: int

    def body(self, payload: bytes) -> bytes:
        """Return the data after the validated inner header."""
        return payload[self.offset + 40:self.offset + self.size]

    def header(self, payload: bytes) -> "HflRecordHeader":
        """Read the inner identifier, clock, and unclassified header words."""
        return HflRecordHeader(*struct.unpack_from("<16sQII", payload, self.offset),
                               struct.unpack_from("<I", payload, self.offset + 36)[0])


@dataclass(frozen=True, slots=True)
class HflRecordHeader:
    identifier: bytes = field(repr=False)
    clock_value: int
    word_24: int
    word_28: int
    word_36: int


def iter_hfl_records(payload: bytes) -> Iterator[HflRecord]:
    """Yield inner record boundaries when the chain consumes the entire payload."""
    header = struct.Struct("<HH")
    offset = 0
    records = []
    while offset + 40 <= len(payload):
        size, header_size = header.unpack_from(payload, offset + 32)
        if header_size != 40 or size < header_size or size % 8 or offset + size > len(payload):
            return
        records.append(HflRecord(offset, size))
        offset += size
    if offset == len(payload):
        yield from records


def iter_hfl_attachment_id_hits(
    payload: bytes, records: list[HflRecord], identifiers: set[bytes], prefixes: set[bytes],
) -> Iterator[tuple[int, int, bytes]]:
    """Yield known 72-byte IDs wholly contained in a verified inner record."""
    for record, offset, identifier in _iter_hfl_id_hits(payload, records, identifiers, prefixes, 72):
        yield record.offset, offset, identifier


def _iter_hfl_id_hits(payload, records, identifiers, prefixes, width):
    hits = set()
    for prefix in prefixes:
        cursor = 0
        while (offset := payload.find(prefix, cursor)) >= 0:
            identifier = payload[offset:offset + width]
            if identifier in identifiers:
                hits.add((offset, identifier))
            cursor = offset + 1
    if not hits:
        return
    current = iter(records)
    record = next(current, None)
    for offset, identifier in sorted(hits):
        while record is not None and offset >= record.offset + record.size:
            record = next(current, None)
        if record is not None and record.offset + 40 <= offset and offset + width <= record.offset + record.size:
            yield record, offset, identifier


_MESSAGE_ID_LAYOUTS = {
    (6, 327947, 18), (9, 84148306, 106), (9, 84148306, 40),
    (4, 328101, 30), (9, 84148306, 55), (12, 33882269, 46),
}
_ATTACHMENT_ID_SUFFIX = b"\x01\x12\x00\x10\x00"


def iter_hfl_message_id_hits(payload, records, identifiers, prefixes):
    """Yield exact message IDs outside attachment identifiers in known record layouts."""
    for record, offset, identifier in _iter_hfl_id_hits(payload, records, identifiers, prefixes, 51):
        record_offset = record.offset
        header = record.header(payload)
        position = offset - record_offset - 40
        if (header.word_28, header.word_36, position) not in _MESSAGE_ID_LAYOUTS:
            continue
        if (offset + 72 <= record_offset + record.size
                and payload[offset + 51:offset + 56] == _ATTACHMENT_ID_SUFFIX):
            continue
        yield record_offset, offset, identifier


_ATTACHMENT_SIZE_LAYOUTS = {
    (15, 17104982, 44): (129, 131),
    (19, 17105086, 92): (126, 128),
    (22, 17105462, 109): (131, 133),
}


def decode_hfl_attachment_descriptor_size(
    payload: bytes, record: HflRecord, identifier_offset: int,
) -> int | None:
    """Read the descriptor size in a corroborated HFL record layout."""
    header = record.header(payload)
    position = identifier_offset - record.offset - 40
    offsets = _ATTACHMENT_SIZE_LAYOUTS.get((header.word_28, header.word_36, position), ())
    body = record.body(payload)
    sizes = []
    for relative in offsets:
        start = position + relative
        if start + 6 > len(body) or body[start - 2:start] != b"\x00\x16" or body[start + 4:start + 6] != bytes(2):
            continue
        sizes.append(struct.unpack_from("<I", body, start)[0])
    return sizes[0] if len(sizes) == 1 else None


def iter_hfl_category_id_hits(payload: bytes, records, category_definitions):
    """Locate exact catalog ID pairs and, where bounded, their inner record."""
    from hxdecode.omc_categories import iter_omc_category_id_pairs

    records = tuple(records)
    for category_id, at in iter_omc_category_id_pairs(payload, category_definitions):
        owner = next((record for record in records
                      if record.offset + 40 <= at and at + 52 <= record.offset + record.size), None)
        yield category_id, at, owner
