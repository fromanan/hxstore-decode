"""Decode URL-scan metadata stored in Outlook mail payloads."""

import base64
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime

from hxdecode.extract import extract_utf16le_strings


_FIELDS = (
    "IsUrlBeingScanned", "UrlWriteTime", "ASDirectionality", "PhishEdu", "MsgScanSuspicionLevel",
)
_PREFIX = base64.b64encode(b'{"IsUrlBeingScanned'[:18]).decode("ascii")
_ENCODED_PREFIX = _PREFIX.encode("utf-16-le")


_URL_WRITE_TIME = re.compile(
    r"([0-9]{1,2})/([0-9]{1,2})/([0-9]{4}) ([0-9]{1,2}):([0-9]{2}):([0-9]{2}) (AM|PM)"
)


def parse_url_write_time(value: str) -> datetime | None:
    """Read the observed clock string without inferring a timezone."""
    match = _URL_WRITE_TIME.fullmatch(value)
    if match is None:
        return None
    month, day, year, hour, minute, second = map(int, match.groups()[:6])
    if not 1 <= hour <= 12:
        return None
    hour = hour % 12 + (12 if match[7] == "PM" else 0)
    try:
        return datetime(year, month, day, hour, minute, second)
    except ValueError:
        return None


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
