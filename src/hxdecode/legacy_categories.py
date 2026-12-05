"""Decode standalone legacy Outlook category definitions."""

from dataclasses import dataclass
import struct


_MAGIC = bytes.fromhex("d00d00000100000001000000")
_NAME_OFFSET = 118
_TRAILER_SIZE = 68


@dataclass(frozen=True, slots=True)
class LegacyCategory:
    record_id: int
    name: str
    color_bytes: bytes


def decode_legacy_category(data: bytes) -> LegacyCategory | None:
    """Read the verified .olk15Category layout, retaining raw color bytes."""
    if len(data) < _NAME_OFFSET + _TRAILER_SIZE or not data.startswith(_MAGIC):
        return None
    record_id = struct.unpack_from("<I", data, 12)[0]
    repeated_id = struct.unpack_from("<I", data, 108)[0]
    name_size = struct.unpack_from("<I", data, 72)[0]
    if (
        not record_id or record_id != repeated_id or not name_size or name_size % 2
        or _NAME_OFFSET + name_size + _TRAILER_SIZE != len(data)
    ):
        return None
    try:
        name = data[_NAME_OFFSET:_NAME_OFFSET + name_size].decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    if "\0" in name:
        return None
    return LegacyCategory(record_id, name, data[112:118])
