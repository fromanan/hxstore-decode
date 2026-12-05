"""Read structural frame boundaries in Outlook HFL companions."""

from dataclasses import dataclass
import struct
from collections.abc import Iterator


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
