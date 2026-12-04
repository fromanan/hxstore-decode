"""Decode structurally verified 0x10013 mixed-record headers."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import struct


MIXED_FORMAT = 0x10013
OBJECT_NAMES = {
    0x004D: "folder",
    0x0068: "calendar_item",
    0x00BF: "message_header",
    0x00E0: "contact",
    0x0120: "search_session",
}


@dataclass(frozen=True, slots=True)
class MixedHeader:
    object_type: int
    account_root_id: int
    entry_count: int
    declared_size: int

    @property
    def object_name(self):
        return OBJECT_NAMES.get(self.object_type)


def decode_mixed_header(record_id, data):
    """Validate the layout signature and embedded ID before exposing fields."""
    if len(data) < 64 or data[:8] != bytes(8):
        return None
    count, size, version, tag, local_id = struct.unpack_from("<IIHHI", data, 8)
    if version != 6 or tag != 0x0570 or local_id != record_id or not 1 <= count <= 10:
        return None
    return MixedHeader(
        struct.unpack_from("<H", data, 44)[0],
        struct.unpack_from("<I", data, 48)[0],
        count,
        size,
    )


_SECTION_MARKER = bytes.fromhex("00010000000001")
_SECTION_HEADER = struct.Struct("<IHHIHH")


@dataclass(frozen=True, slots=True)
class MixedSectionHeader:
    offset: int
    declared_length: int
    subtype: int
    object_type: int

    def payload(self, data: bytes) -> bytes:
        start = self.offset + _SECTION_HEADER.size
        return data[start:start + self.declared_length]


def iter_mixed_section_headers(record_id: int, data: bytes):
    """Yield bounded section headers with an exact marker and repeated length."""
    if decode_mixed_header(record_id, data) is None:
        return
    position = 64
    while (marker := data.find(_SECTION_MARKER, position)) >= 0:
        position = marker + 1
        offset = marker + len(_SECTION_MARKER)
        if offset + _SECTION_HEADER.size > len(data):
            break
        length, version, subtype, repeated, padding, object_type = _SECTION_HEADER.unpack_from(data, offset)
        if (
            version == 5 and padding == 0 and subtype and object_type
            and length == repeated and length > 0
            and offset + _SECTION_HEADER.size + length <= len(data)
        ):
            yield MixedSectionHeader(offset, length, subtype, object_type)


@dataclass(frozen=True, slots=True)
class MixedMessageTimes:
    sent_at: datetime | None
    received_at: datetime | None


_DOTNET_EPOCH = datetime(1, 1, 1, tzinfo=timezone.utc)


def _mixed_timestamp(data: bytes, offset: int) -> datetime | None:
    ticks = struct.unpack_from("<Q", data, offset)[0]
    try:
        timestamp = _DOTNET_EPOCH + timedelta(microseconds=ticks // 10)
    except OverflowError:
        return None
    return timestamp if 1990 <= timestamp.year <= 2100 else None


def decode_mixed_message_times(record_id: int, data: bytes) -> MixedMessageTimes | None:
    """Decode sent and received timestamps for the corroborated message-header layout."""
    header = decode_mixed_header(record_id, data)
    if header is None or header.object_name != "message_header":
        return None
    for section in iter_mixed_section_headers(record_id, data):
        if (section.offset, section.subtype, section.object_type) != (270, 0x060F, 0x00C9):
            continue
        if section.offset + _SECTION_HEADER.size + section.declared_length < 1010:
            return None
        return MixedMessageTimes(_mixed_timestamp(data, 1002), _mixed_timestamp(data, 562))
    return None
