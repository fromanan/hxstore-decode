"""Decode structurally verified 0x10013 mixed-record headers."""

from dataclasses import dataclass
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
