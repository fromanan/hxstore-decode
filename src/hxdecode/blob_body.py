"""Index rich HxStore blob bodies by exact message identity and timestamp."""

from dataclasses import dataclass, field
from datetime import datetime
import struct

from hxdecode.blob import BlobDecode
from hxdecode.body import extract_html_body, message_id_candidate
from hxdecode.extract import extract_dotnet_timestamp, extract_utf16le_strings


@dataclass(frozen=True, slots=True)
class BlobBody:
    offset: int
    html: str = field(repr=False)


class BlobBodyIndex:
    def __init__(self):
        self._bodies: dict[tuple[str, datetime], BlobBody | None] = {}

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
        message_id = message_id_candidate(strings)
        when = extract_dotnet_timestamp(payload)
        if message_id is None or when is None:
            return
        key = (message_id, when)
        candidate = BlobBody(blob.offset, html)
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
