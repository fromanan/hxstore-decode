"""Decode URL-scan metadata stored in Outlook mail payloads."""

import base64
import json
from collections.abc import Iterator
from dataclasses import dataclass

from hxdecode.extract import extract_utf16le_strings


_FIELDS = (
    "IsUrlBeingScanned", "UrlWriteTime", "ASDirectionality", "PhishEdu", "MsgScanSuspicionLevel",
)
_PREFIX = base64.b64encode(b'{"IsUrlBeingScanned'[:18]).decode("ascii")
_ENCODED_PREFIX = _PREFIX.encode("utf-16-le")


@dataclass(frozen=True, slots=True)
class MailUrlScanMetadata:
    field_offset: int
    scan_in_progress: str
    url_write_time: str
    as_directionality: str
    phish_edu: str
    suspicion_level: str


def iter_mail_url_scan_metadata(payload: bytes) -> Iterator[MailUrlScanMetadata]:
    """Yield recognized field values with their offsets in the decoded payload."""
    if _ENCODED_PREFIX not in payload:
        return
    for token in dict.fromkeys(extract_utf16le_strings(payload)):
        if not token.startswith(_PREFIX) or len(token) > 2048:
            continue
        try:
            fields = json.loads(base64.b64decode(token, validate=True))
        except (UnicodeError, ValueError, RecursionError):
            continue
        if not isinstance(fields, dict) or not all(isinstance(fields.get(key), str) for key in _FIELDS):
            continue
        offset = payload.find(token.encode("utf-16-le"))
        if offset >= 0:
            yield MailUrlScanMetadata(offset, *(fields[key] for key in _FIELDS))
