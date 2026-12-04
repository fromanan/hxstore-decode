"""Index rich HxStore blob bodies by exact message identity and timestamp."""

from dataclasses import dataclass, field
from datetime import datetime
import struct

from hxdecode.blob import BlobDecode
from hxdecode.body import extract_html_body, has_closed_html, message_id_candidates
from hxdecode.mixed import decode_mixed_header
from hxdecode.extract import extract_dotnet_timestamp, extract_utf16le_strings


@dataclass(frozen=True, slots=True)
class BlobBody:
    offset: int
    html: str = field(repr=False)


def decode_blob_body_reference(record_id: int, payload: bytes) -> int | None:
    """Read the rich body record ID from a validated mixed message header."""
    header = decode_mixed_header(record_id, payload)
    if header is None or header.object_name != "message_header" or len(payload) < 298:
        return None
    return struct.unpack_from("<I", payload, 294)[0] or None


class BlobBodyIndex:
    def __init__(self):
        self._bodies: dict[tuple[str, datetime], BlobBody | None] = {}

        self._by_offset: dict[int, tuple[BlobBody, frozenset[str], datetime]] = {}

    def add(self, blob: BlobDecode):
        payload = blob.payload
        if blob.status != "decoded" or payload is None or len(payload) < 4:
            return
        # This profile's rich mail objects have these prefixes and a mail marker.
        if struct.unpack_from("<I", payload)[0] not in (2, 3):
            return
        html = extract_html_body(payload)
        if not html:
            return
        strings = extract_utf16le_strings(payload)
        if "IPM.Note" not in strings:
            return
        message_ids = message_id_candidates(strings)
        when = extract_dotnet_timestamp(payload)
        if not message_ids or when is None:
            return
        candidate = BlobBody(blob.offset, html)
        self._by_offset[blob.offset] = (candidate, message_ids, when)
        if len(message_ids) != 1:
            return
        key = (next(iter(message_ids)), when)
        if key not in self._bodies:
            self._bodies[key] = candidate
            return
        existing = self._bodies[key]
        if existing is None:
            return
        if existing.html != html:
            self._bodies[key] = None
        elif blob.offset < existing.offset:
            self._bodies[key] = candidate

    def resolve(self, confirmed_message_id: str, display_time: datetime) -> BlobBody | None:
        """Return a body only for an independently corroborated message identity."""
        return self._bodies.get((confirmed_message_id, display_time))

    def resolve_indexed(
        self, offsets: set[int], display_time: datetime, confirmed_message_id: str | None,
        header_message_ids: frozenset[str] = frozenset(),
    ) -> BlobBody | None:
        """Require a unique verified index address and independent timestamp agreement."""
        if len(offsets) != 1:
            return None
        candidate = self._by_offset.get(next(iter(offsets)))
        if candidate is None:
            return None
        body, message_ids, when = candidate
        if display_time != when or (confirmed_message_id and confirmed_message_id not in message_ids):
            return None
        if len(message_ids) > 1 and not message_ids.issubset(header_message_ids):
            return None
        return body if has_closed_html(body.html) else None
