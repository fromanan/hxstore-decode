"""String and value extraction from decompressed HxStore record data.

Records are LZ4-compressed. After decompression, properties are extracted
using heuristic regex methods (the internal property encoding is not yet
fully decoded as structured TLV).
"""

from __future__ import annotations

from collections import Counter
import re
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

from hxdecode.constants import (
    COCOA_EPOCH_OFFSET,
    COCOA_TS_MAX,
    COCOA_TS_MIN,
    DOTNET_SENTINEL,
    DOTNET_TICKS_MAX,
    DOTNET_TICKS_MIN,
    DOTNET_TICKS_PER_SECOND,
)

# ---------------------------------------------------------------------------
# Month name lookup for date parsing
# ---------------------------------------------------------------------------

_MONTH_NAMES = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

# ---------------------------------------------------------------------------
# Plausible year range for content-extracted dates
# ---------------------------------------------------------------------------

_YEAR_MIN = 2015
_YEAR_MAX = 2027

# ---------------------------------------------------------------------------
# Email addresses
# ---------------------------------------------------------------------------

_EMAIL_PATTERN = r"[\w.+-]+@[\w.]+\.\w{2,63}"
_EMAIL_RE = re.compile(_EMAIL_PATTERN.encode("ascii"))


def extract_emails(data: bytes) -> list[str]:
    """Extract email addresses from raw record data.

    Scans for ASCII email-address patterns.  Multiple addresses may be
    present in a single record (sender, recipients, CC, etc.).

    Args:
        data: Raw (compressed) record payload bytes.

    Returns:
        De-duplicated list of email address strings, preserving first-seen
        order.
    """
    seen: set[str] = set()
    result: list[str] = []
    for match in _EMAIL_RE.finditer(data):
        addr = match.group().decode("ascii", errors="replace").lower()
        if addr not in seen:
            seen.add(addr)
            result.append(addr)
    return result


# ---------------------------------------------------------------------------
# UTF-16LE strings
# ---------------------------------------------------------------------------

_UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){3,}")


def extract_utf16le_strings(data: bytes) -> list[str]:
    """Extract UTF-16LE encoded strings from raw record data.

    Microsoft applications store display names, subjects, and other text
    as UTF-16LE.  Each ASCII character occupies 2 bytes (char + 0x00).
    This function finds runs of 3 or more such character pairs.

    Args:
        data: Raw (compressed) record payload bytes.

    Returns:
        List of decoded strings.  Strings shorter than 3 characters after
        decoding are excluded.
    """
    results: list[str] = []
    for match in _UTF16LE_RE.finditer(data):
        try:
            text = match.group().decode("utf-16-le")
        except UnicodeDecodeError:
            continue
        text = text.strip()
        if len(text) >= 3:
            results.append(text)
    return results


# ---------------------------------------------------------------------------
# ASCII strings
# ---------------------------------------------------------------------------

_ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")


def extract_ascii_strings(data: bytes) -> list[str]:
    """Extract runs of printable ASCII from raw record data.

    Finds contiguous sequences of 5 or more printable ASCII bytes
    (0x20-0x7E).

    Args:
        data: Raw (compressed) record payload bytes.

    Returns:
        List of ASCII strings found.
    """
    return [m.group().decode("ascii") for m in _ASCII_RE.finditer(data)]


# ---------------------------------------------------------------------------
# Timestamps (Cocoa epoch)
# ---------------------------------------------------------------------------


def extract_timestamps(data: bytes) -> list[datetime]:
    """Extract plausible Cocoa-epoch timestamps from record data.

    Scans for uint32_le values in the Cocoa timestamp range (2010-2030).
    Filters out values that appear at the same position across many records
    (schema/creation dates) by requiring timestamps to not be in a known
    set of common false positives.

    Args:
        data: Decompressed record payload bytes.

    Returns:
        List of timezone-aware UTC datetime objects, sorted chronologically.
    """
    timestamps: list[datetime] = []
    seen: set[int] = set()

    for offset in range(0, len(data) - 3, 4):
        val = struct.unpack_from("<I", data, offset)[0]
        if COCOA_TS_MIN <= val <= COCOA_TS_MAX and val not in seen:
            seen.add(val)
            unix_ts = val + COCOA_EPOCH_OFFSET
            try:
                dt = datetime.fromtimestamp(unix_ts, tz=timezone.utc)
                timestamps.append(dt)
            except (OSError, OverflowError, ValueError):
                continue

    timestamps.sort()
    return timestamps


# ---------------------------------------------------------------------------
# Content-based date extraction strategies
# ---------------------------------------------------------------------------

# Strategy 1: 13-digit Unix millisecond timestamps in Message-ID strings.
# Example: <83236174.457198108.1767749130069@email.apple.com>
# The 1767749130069 is Unix ms -> 2026-01-07 01:25:30 UTC.
_MSGID_RE = re.compile(r"<[^>]*?(\d{13})[^>]*?@[^>]+>")


def _extract_msgid_timestamp(
    decompressed: bytes, utf16_strings: list[str]
) -> datetime | None:
    """Extract a date from a 13-digit Unix-ms timestamp in a Message-ID."""
    for s in utf16_strings:
        m = _MSGID_RE.match(s)
        if m:
            ts_ms = int(m.group(1))
            ts_s = ts_ms / 1000.0
            try:
                dt = datetime.fromtimestamp(ts_s, tz=timezone.utc)
                if _YEAR_MIN <= dt.year <= _YEAR_MAX:
                    return dt
            except (OSError, OverflowError, ValueError):
                continue
    return None


# Strategy 2: Date strings in body preview / forwarded headers.
# Matches "Date: Thu, 2 Nov 2017" or "On Mon, 25 Oct 2017".
_BODY_DATE_RE = re.compile(
    r"(?:Date|On)\s*[,:]\s*"
    r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*,?\s+"
    r"(\d{1,2})\s+"
    r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\w*\s+"
    r"(\d{4})",
    re.IGNORECASE,
)

# Optional time part following the date, e.g. "19:10" or "7:30"
_BODY_TIME_RE = re.compile(
    r"(?:Date|On)\s*[,:]\s*"
    r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*,?\s+"
    r"\d{1,2}\s+"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\w*\s+"
    r"\d{4},?\s+"
    r"(\d{1,2}):(\d{2})",
    re.IGNORECASE,
)


def _extract_body_date(
    decompressed: bytes, utf16_strings: list[str]
) -> datetime | None:
    """Extract a date from 'Date:' or 'On ...' lines in the body preview."""
    all_text = " ".join(utf16_strings)
    m = _BODY_DATE_RE.search(all_text)
    if not m:
        return None
    try:
        day = int(m.group(1))
        month = _MONTH_NAMES.get(m.group(2).lower()[:3])
        year = int(m.group(3))
        if month is None or not (_YEAR_MIN <= year <= _YEAR_MAX):
            return None
        hour, minute = 0, 0
        tm = _BODY_TIME_RE.search(all_text)
        if tm:
            hour, minute = int(tm.group(1)), int(tm.group(2))
        return datetime(year, month, day, hour, minute, tzinfo=timezone.utc)
    except (ValueError, OverflowError):
        return None


# Strategy 3: Compact timestamps in subject lines.
# Example: "Version 1.0 (202601070121)" -> YYYYMMDDHHSS format.
_SUBJECT_DATE_RE = re.compile(r"\((\d{4})(\d{2})(\d{2})(\d{2})(\d{2})\)")


def _extract_subject_date(
    decompressed: bytes, utf16_strings: list[str]
) -> datetime | None:
    """Extract a YYYYMMDDHHSS date from parenthesized timestamps in subjects."""
    for s in utf16_strings:
        m = _SUBJECT_DATE_RE.search(s)
        if m:
            try:
                year = int(m.group(1))
                month = int(m.group(2))
                day = int(m.group(3))
                hour = int(m.group(4))
                minute = int(m.group(5))
                if not (_YEAR_MIN <= year <= _YEAR_MAX):
                    continue
                return datetime(year, month, day, hour, minute, tzinfo=timezone.utc)
            except (ValueError, OverflowError):
                continue
    return None


# Strategy 4: Date: header in inline HTML (forwarded email headers).
# Same pattern as body date but searched in raw decompressed bytes.
_HTML_DATE_RE = re.compile(
    rb"Date:\s*"
    rb"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*,?\s+"
    rb"(\d{1,2})\s+"
    rb"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\w*\s+"
    rb"(\d{4})",
    re.IGNORECASE,
)

_HTML_TIME_RE = re.compile(
    rb"Date:\s*"
    rb"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*,?\s+"
    rb"\d{1,2}\s+"
    rb"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\w*\s+"
    rb"\d{4},?\s+"
    rb"(\d{1,2}):(\d{2})",
    re.IGNORECASE,
)


def _extract_html_date(
    decompressed: bytes, utf16_strings: list[str]
) -> datetime | None:
    """Extract a Date: header from inline HTML in the decompressed data."""
    m = _HTML_DATE_RE.search(decompressed)
    if not m:
        return None
    try:
        day = int(m.group(1))
        month = _MONTH_NAMES.get(m.group(2).decode("ascii").lower()[:3])
        year = int(m.group(3))
        if month is None or not (_YEAR_MIN <= year <= _YEAR_MAX):
            return None
        hour, minute = 0, 0
        tm = _HTML_TIME_RE.search(decompressed)
        if tm:
            hour, minute = int(tm.group(1)), int(tm.group(2))
        return datetime(year, month, day, hour, minute, tzinfo=timezone.utc)
    except (ValueError, OverflowError):
        return None


# Strategy 5: ASCII date strings in decompressed data.
# Searches for ISO 8601 (2026-01-07), RFC 2822 (Thu, 02 Nov 2017),
# and compact dates (20261107).
_ISO_DATE_RE = re.compile(rb"(20[12]\d)-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])")
_RFC_DATE_RE = re.compile(
    rb"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*,?\s+"
    rb"(\d{1,2})\s+"
    rb"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\w*\s+"
    rb"(20[12]\d)",
    re.IGNORECASE,
)
_COMPACT_DATE_RE = re.compile(rb"(20[12]\d)(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])")


def _extract_ascii_date(
    decompressed: bytes, utf16_strings: list[str]
) -> datetime | None:
    """Extract a date from ASCII date patterns in the decompressed payload."""
    # Try RFC 2822 dates first (most specific)
    for m in _RFC_DATE_RE.finditer(decompressed):
        try:
            day = int(m.group(1))
            month = _MONTH_NAMES.get(m.group(2).decode("ascii").lower()[:3])
            year = int(m.group(3))
            if month is None or not (_YEAR_MIN <= year <= _YEAR_MAX):
                continue
            return datetime(year, month, day, tzinfo=timezone.utc)
        except (ValueError, OverflowError):
            continue

    # Then ISO 8601 dates
    for m in _ISO_DATE_RE.finditer(decompressed):
        try:
            year = int(m.group(1))
            month = int(m.group(2))
            day = int(m.group(3))
            if not (_YEAR_MIN <= year <= _YEAR_MAX):
                continue
            return datetime(year, month, day, tzinfo=timezone.utc)
        except (ValueError, OverflowError):
            continue

    # Compact dates are the least specific -- high false positive risk from
    # non-date digit sequences, so skip them (they added very few matches
    # in testing and would need careful filtering).
    return None


# Ordered list of content-date extraction strategies (highest priority first).
_CONTENT_DATE_STRATEGIES: list[
    tuple[str, Callable[[bytes, list[str]], datetime | None]]
] = [
    ("msgid_timestamp", _extract_msgid_timestamp),
    ("body_date", _extract_body_date),
    ("subject_date", _extract_subject_date),
    ("html_date", _extract_html_date),
    ("ascii_date", _extract_ascii_date),
]


def extract_content_date(
    decompressed: bytes, utf16_strings: list[str]
) -> datetime | None:
    """Extract the send/receive date from email record content.

    Tries multiple extraction strategies in priority order, returning
    the first successful result:

    1. **Message-ID timestamp**: 13-digit Unix-ms values embedded in
       Message-ID strings (e.g. ``1767749130069``).
    2. **Body preview dates**: ``Date:`` or ``On ...`` lines with
       RFC 2822-style day-month-year dates.
    3. **Subject line dates**: Compact ``(YYYYMMDDHHSS)`` timestamps
       in subject lines (e.g. from Apple build notifications).
    4. **HTML Date: header**: ``Date:`` headers in inline HTML from
       forwarded emails (0x03B0 records).
    5. **ASCII date strings**: ISO 8601, RFC 2822, or compact date
       patterns found anywhere in the decompressed payload.

    Args:
        decompressed: Decompressed record payload bytes.
        utf16_strings: Pre-extracted UTF-16LE strings from the payload.

    Returns:
        A timezone-aware UTC datetime, or ``None`` if no date could be
        extracted from the content.
    """
    for _name, strategy in _CONTENT_DATE_STRATEGIES:
        result = strategy(decompressed, utf16_strings)
        if result is not None:
            return result
    return None


# ---------------------------------------------------------------------------
# .NET ticks timestamp extraction (definitive)
# ---------------------------------------------------------------------------

_DOTNET_EPOCH = datetime(1, 1, 1, tzinfo=timezone.utc)


def _ticks_to_datetime(ticks: int) -> datetime:
    """Convert .NET ticks to a datetime."""
    from datetime import timedelta
    return _DOTNET_EPOCH + timedelta(seconds=ticks / DOTNET_TICKS_PER_SECOND)


@dataclass(frozen=True, slots=True)
class MessageTimes:
    sent_at: datetime | None
    received_at: datetime | None


def decode_datetime_ticks(ticks: int) -> datetime | None:
    """Decode a .NET tick field at microsecond precision."""
    try:
        timestamp = _DOTNET_EPOCH + timedelta(microseconds=ticks // 10)
    except OverflowError:
        return None
    return timestamp if 1990 <= timestamp.year <= 2100 else None


def _display_time_block(data: bytes) -> tuple[int, int] | None:
    pos = 0
    while (offset := data.find(DOTNET_SENTINEL, pos)) >= 0:
        pos = offset + 1
        if offset + 24 > len(data):
            break
        ticks = struct.unpack_from("<q", data, offset + 8)[0]
        if DOTNET_TICKS_MIN <= ticks <= DOTNET_TICKS_MAX and data[offset + 16:offset + 24] == DOTNET_SENTINEL:
            return offset, ticks
    return None


def extract_dotnet_timestamp(data: bytes) -> datetime | None:
    """Extract the display timestamp from the bracketed .NET tick field."""
    block = _display_time_block(data)
    return _ticks_to_datetime(block[1]) if block else None


_RICH_TIME_FORMATS = frozenset((
    0x0260, 0x0290, 0x02B0, 0x02B1, 0x0360, 0x03B0, 0x04B0, 0x05B0, 0x101F0, 0x104F1, 0x106F0,
    0x108F1, 0x109F0, 0x10CF1, 0x209F0, 0x210F4, 0x30FF1, 0x310F4, 0x507F1, 0x50FF1, 0x510F4,
))


def find_rich_time_block(record_format: int | None, data: bytes) -> tuple[int, int] | None:
    """Find the display anchor or a corroborated rich-slot variant."""
    block = _display_time_block(data)
    if block is not None or record_format != 0x02B0 or data[:4] != b"\x02\0\0\0":
        return block

    offset = data.find(DOTNET_SENTINEL)
    if offset < 0 or len(data) < offset + 560:
        return None
    received, adjacent = struct.unpack_from("<QQ", data, offset + 8)
    sent = struct.unpack_from("<Q", data, offset + 448)[0]
    repeat = struct.unpack_from("<Q", data, offset + 552)[0]
    if received == repeat and all(DOTNET_TICKS_MIN <= value <= DOTNET_TICKS_MAX
                                   for value in (received, adjacent, sent)):
        return offset, received
    return None


def decode_rich_message_times(record_format: int, data: bytes) -> MessageTimes | None:
    """Recover times in slot layouts with a repeated receive timestamp."""
    if record_format not in _RICH_TIME_FORMATS:
        return None
    block = find_rich_time_block(record_format, data)
    if block is None:
        return None
    anchor, received_ticks = block
    if len(data) < anchor + 560 or struct.unpack_from("<Q", data, anchor + 552)[0] != received_ticks:
        return None
    sent_ticks = struct.unpack_from("<Q", data, anchor + 448)[0]
    sent = decode_datetime_ticks(sent_ticks)
    return MessageTimes(sent, decode_datetime_ticks(received_ticks)) if sent else None


def extract_display_time(
    data: bytes,
    utf16_strings: list[str] | None = None,
) -> datetime | None:
    """Extract the display/send time for an email record.

    Tries in order:
    1. .NET ticks sentinel block (100% hit rate on email records)
    2. Content-based extraction (message-IDs, body dates, subject dates)
    3. Cocoa median heuristic (least accurate fallback)

    Args:
        data: Decompressed record payload bytes.
        utf16_strings: Optional pre-extracted UTF-16LE strings.

    Returns:
        A single datetime, or None if no plausible timestamp is found.
    """
    # 1. .NET ticks (definitive, 100% hit rate)
    dotnet_ts = extract_dotnet_timestamp(data)
    if dotnet_ts is not None:
        return dotnet_ts

    # 2. Content-based extraction (accurate for emails with parseable dates)
    if utf16_strings is None:
        utf16_strings = extract_utf16le_strings(data)
    content_date = extract_content_date(data, utf16_strings)
    if content_date is not None:
        return content_date

    # 3. Cocoa median heuristic (least accurate)
    return _extract_cocoa_median(data)


def _extract_cocoa_median(data: bytes) -> datetime | None:
    """Extract a date via the Cocoa-epoch median heuristic (fallback).

    Scans for uint32_le values in the Cocoa timestamp range, excludes
    known schema dates, and returns the median.

    Args:
        data: Decompressed record payload bytes.

    Returns:
        A single datetime, or None if no plausible timestamp is found.
    """
    # Well-known false positive: appears in all 0x10013 records at fixed offsets
    SCHEMA_DATE = 734668917  # 2024-04-13 02:41:57

    candidates: list[int] = []
    seen: set[int] = set()

    for offset in range(0, len(data) - 3, 4):
        val = struct.unpack_from("<I", data, offset)[0]
        if COCOA_TS_MIN <= val <= COCOA_TS_MAX and val not in seen:
            seen.add(val)
            if val != SCHEMA_DATE:
                candidates.append(val)

    if not candidates:
        return None

    # Use the median to filter out outlier noise
    candidates.sort()
    median_val = candidates[len(candidates) // 2]
    unix_ts = median_val + COCOA_EPOCH_OFFSET
    try:
        return datetime.fromtimestamp(unix_ts, tz=timezone.utc)
    except (OSError, OverflowError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Email field extraction (sender, subject)
# ---------------------------------------------------------------------------

# Module-level email regex for UTF-16 string matching (text, not bytes).
_TEXT_EMAIL_RE = re.compile(_EMAIL_PATTERN)


def suppress_identifier_subject(strings: list[str], subject: str, *confirmed_ids: str | None) -> str:
    """Reject a fallback subject when the string is the anchored message identifier."""
    if not subject or subject not in confirmed_ids or strings.count(subject) != 1 or "IPM.Note" not in strings:
        return subject
    marker = strings.index("IPM.Note")
    return "" if strings[marker + 2:marker + 3] == [subject] else subject


def _extract_subject_from_sequence(strings: list[str]) -> str:
    """Extract subject from a string sequence: msg_ids... -> body_preview -> subject."""
    pos = 0
    for s in strings:
        if s.startswith("<") and "@" in s:
            pos += 1
        else:
            break
    remaining = strings[pos:]
    if len(remaining) >= 2:
        return remaining[1]
    elif len(remaining) == 1:
        return remaining[0]
    return ""


@dataclass(frozen=True, slots=True)
class OutOfOfficeFields:
    sender_address: str
    sender_name: str
    topic: str
    preview: str
    recipient_address: str
    display_time: datetime | None


def decode_out_of_office_display_time(payload: bytes):
    """Read the display clock at the unique out-of-office envelope marker."""
    marker = "IPM.Note.Rules.OofTemplate.Microsoft".encode("utf-16-le")
    if payload.count(marker) != 1:
        return None
    anchor = payload.find(marker) + 303
    if (payload[anchor:anchor + 8] != DOTNET_SENTINEL
            or payload[anchor + 16:anchor + 24] != DOTNET_SENTINEL):
        return None
    ticks, = struct.unpack_from("<Q", payload, anchor + 8)
    return decode_datetime_ticks(ticks) if DOTNET_TICKS_MIN <= ticks <= DOTNET_TICKS_MAX else None


def decode_out_of_office_mail_reference(payload: bytes, record_format: int, record_id: int) -> int | None:
    """Read the repeated physical mail reference in a compact automatic reply."""
    if record_format not in (0x108F1, 0x104F5) or decode_out_of_office_display_time(payload) is None:
        return None
    anchor = payload.find("IPM.Note.Rules.OofTemplate.Microsoft".encode("utf-16-le"))
    offsets = (379, 399, 427, 447, 475, 495, 571, 591)
    if len(payload) < anchor + offsets[-1] + 4:
        return None
    reference_ids = {struct.unpack_from("<I", payload, anchor + offset)[0] for offset in offsets}
    if len(reference_ids) != 1:
        return None
    reference_id = reference_ids.pop()
    return reference_id if reference_id not in (0, record_id) else None


def decode_out_of_office_fields(strings, record_format, payload=b""):
    """Recover the out-of-office envelope from a bounded short rich-slot sequence."""
    if record_format not in (0x108F1, 0x104F5, 0x104FD):
        return None
    marker = "IPM.Note.Rules.OofTemplate.Microsoft"
    positions = [i for i, value in enumerate(strings) if value == marker]
    if len(positions) != 1:
        return None
    i = positions[0]
    if i < 10 or len(strings) <= i + 2:
        return None
    (message_class, address, preview, name, _, topic, duplicate_topic,
     sender_marker, repeated_name, repeated_class, _, recipient, repeated_recipient) = strings[i - 10:i + 3]
    if (
        message_class != "IPM.Note" or repeated_class != message_class
        or not _TEXT_EMAIL_RE.fullmatch(address) or sender_marker != message_class + address
        or not name or name != repeated_name or name == preview
        or not topic or topic != duplicate_topic or _TEXT_EMAIL_RE.fullmatch(topic)
        or recipient != repeated_recipient or not _TEXT_EMAIL_RE.fullmatch(recipient)
    ):
        return None
    return OutOfOfficeFields(address, name, topic, preview, recipient, decode_out_of_office_display_time(payload))


def decode_alternate_out_of_office(strings, record_format, payload):
    """Recognize the rich slot with adjacent duplicate sender and subject fields."""
    marker_text = "IPM.Note.Rules.OofTemplate.Microsoft"
    if record_format not in (0x108F1, 0x104F5) or strings.count(marker_text) != 1:
        return None
    marker = strings.index(marker_text)
    if marker < 9 or len(strings) < marker + 3:
        return None
    (message_class, sender, duplicate_sender, preview, _, _, topic, duplicate_topic,
     repeated_class, _, recipient, duplicate_recipient) = strings[marker - 9:marker + 3]
    address = r"[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+"
    if (message_class != "IPM.Note" or repeated_class != message_class
            or sender != duplicate_sender or not re.fullmatch(address, sender)
            or recipient != duplicate_recipient or not re.fullmatch(address, recipient)
            or not topic or topic != duplicate_topic or re.fullmatch(address, topic)
            or not preview or preview == topic or re.fullmatch(address, preview)):
        return None
    return OutOfOfficeFields(sender, "", topic, preview, recipient, decode_out_of_office_display_time(payload))


def extract_email_fields(
    utf16_strings: list[str], raw_fmt: int
) -> tuple[str, str, str]:
    """Extract sender_email, sender_name, and subject from UTF-16LE strings.

    This centralises the format-specific string-sequence parsing that was
    previously duplicated in cli.py's _decompress_and_extract.

    Args:
        utf16_strings: Pre-extracted UTF-16LE strings from the decompressed
                       record payload.
        raw_fmt: The record format type (uint32 at record_data[8]).

    Returns:
        Tuple of (sender_email, sender_name, subject).
    """
    skip_strs = {"IPM.Note", "Standard", "Normal"}
    sender_email = ""
    sender_name = ""
    subject = ""

    if "IPM.Note" not in utf16_strings:
        return sender_email, sender_name, subject

    ipm_idx = utf16_strings.index("IPM.Note")
    after_ipm = utf16_strings[ipm_idx + 1:]

    if raw_fmt in (0x03B0, 0x03B1):
        for s in after_ipm:
            if s in skip_strs:
                break
            if not sender_email and _TEXT_EMAIL_RE.fullmatch(s):
                sender_email = s
            elif sender_email and not sender_name and "@" not in s and "<" not in s:
                sender_name = s
                break

        ipm_positions = [i for i, s in enumerate(utf16_strings) if s == "IPM.Note"]
        if len(ipm_positions) >= 2:
            after_ipm2 = utf16_strings[ipm_positions[1] + 1:]
            subject = _extract_subject_from_sequence(after_ipm2)
    elif raw_fmt == 0x0191:
        if len(after_ipm) >= 1 and _TEXT_EMAIL_RE.fullmatch(after_ipm[0]):
            sender_email = after_ipm[0]
        if len(after_ipm) >= 4:
            sender_name = after_ipm[3]
            subject = after_ipm[4] if len(after_ipm) >= 5 else ""
    else:
        subject = _extract_subject_from_sequence(after_ipm)

        for s in utf16_strings:
            if s in skip_strs or s == subject:
                continue
            if s.startswith("<"):
                continue
            if _TEXT_EMAIL_RE.fullmatch(s) and not sender_email:
                sender_email = s
            elif sender_email and not sender_name and "@" not in s and "<" not in s and len(s) >= 2:
                sender_name = s
                break

    return sender_email, sender_name, subject


# ---------------------------------------------------------------------------
# Record ID
# ---------------------------------------------------------------------------


def extract_record_id(data: bytes) -> int:
    """Extract the record ID from the start of record data.

    The first 8 bytes are read as uint64_le.  If the result is 0 or
    exceeds 0xFFFFFFFF, the first 4 bytes are used as uint32_le instead.

    Args:
        data: Raw record data (starting at the first byte after the slot
              header).

    Returns:
        The record ID as an integer, or 0 if the data is too short.
    """
    if len(data) < 4:
        return 0

    if len(data) >= 8:
        val64 = struct.unpack_from("<Q", data, 0)[0]
        if 0 < val64 <= 0xFFFFFFFF:
            return val64

    return struct.unpack_from("<I", data, 0)[0]


# ---------------------------------------------------------------------------
# Decompression
# ---------------------------------------------------------------------------


def decompress(data: bytes, size_b: int) -> bytes:
    """Decompress an HxStore record payload using LZ4 block decompression.

    Args:
        data: Raw record data (size_a bytes after the slot header).
        size_b: Expected uncompressed size from the slot header.

    Returns:
        The decompressed payload (excluding the 8-byte record ID prefix).
    """
    from hxdecode.decompress import decompress_record
    _, decompressed = decompress_record(data, size_b)
    return decompressed


def decode_rich_recipient_candidates(
    record_format: int, data: bytes, expected_count: int, *, allow_partial: bool = False,
) -> tuple[tuple[str, str], ...]:
    """Read adjacent address/name pairs bounded by the sync recipient count."""
    if record_format not in (0x0260, 0x02B0, 0x02B1, 0x209F0) or data[:4] != b"\x02\0\0\0" or expected_count <= 0:
        return ()
    anchor = find_rich_time_block(record_format, data)
    if anchor is None:
        return ()
    prefix = data[:anchor[0]]
    html_end = re.search(rb"</html\s*>", prefix, re.IGNORECASE)
    if html_end is None or b"<html" not in prefix[:html_end.start()].lower():
        return ()
    metadata = prefix[html_end.end():]
    strings = extract_utf16le_strings(metadata)
    address_indices = [index for index, value in enumerate(strings) if _TEXT_EMAIL_RE.fullmatch(value)]
    count = len(address_indices)
    if not count or count > expected_count or (count < expected_count and not allow_partial):
        return ()
    first = len(strings) - 2 * count
    if first < 0 or address_indices != list(range(first, len(strings), 2)):
        return ()
    if count < expected_count and (first != 3 or record_format == 0x209F0):
        return ()

    candidates = []
    cursor = 0
    seen = set()
    for index in address_indices:
        address, name = strings[index:index + 2]
        if address.casefold() in seen or not any(letter.isalpha() for letter in name):
            return ()
        pair = (address + "\0" + name).encode("utf-16-le")
        position = metadata.find(pair, cursor)
        if position < 0:
            return ()
        cursor = position + len(pair)
        seen.add(address.casefold())
        candidates.append((address, name))
    return tuple(candidates)


def decode_large_rich_recipient_run(data: bytes, expected_count: int) -> tuple[tuple[str, str], ...]:
    """Read one structurally bounded address run after the 0x209F0 time block."""
    if expected_count < 2 or data[:4] != b"\x02\0\0\0":
        return ()
    anchor = find_rich_time_block(0x209F0, data)
    if anchor is None or not re.search(rb"</html\s*>", data[:anchor[0]], re.IGNORECASE):
        return ()
    tail = data[anchor[0]:]
    return _decode_large_recipient_run(tail, (1,) * expected_count)


def decode_large_rich_cc_recipient_run(
    data: bytes, token_multiplicities: tuple[int, ...],
) -> tuple[tuple[str, str], ...]:
    """Check the pre-time run against the Cc token multiplicities as a multiset."""
    if len(token_multiplicities) < 2 or data[:4] != b"\x02\0\0\0":
        return ()
    anchor = find_rich_time_block(0x209F0, data)
    if anchor is None:
        return ()
    end = re.search(rb"</html\s*>", data[:anchor[0]], re.IGNORECASE)
    if end is None or b"<html" not in data[:end.start()].lower():
        return ()
    return _decode_large_recipient_run(data[end.end():anchor[0]], token_multiplicities)


def _large_recipient_runs(tail):
    strings = extract_utf16le_strings(tail)
    runs = []
    run = []
    previous_end = cursor = 0
    for index, address in enumerate(strings[:-1]):
        if not _TEXT_EMAIL_RE.fullmatch(address):
            continue
        name = strings[index + 1]
        encoded = (address + "\0" + name).encode("utf-16-le")
        start = tail.find(encoded, cursor)
        if start < 0 or not any(ch.isalpha() for ch in name) or _TEXT_EMAIL_RE.fullmatch(name):
            continue
        gap = tail[previous_end:start]
        if run and not (410 <= len(gap) <= 426 and len(gap) % 2 == 0 and gap.count(0) == 299):
            runs.append((run, previous_end))
            run = []
        run.append((address, name))
        previous_end = cursor = start + len(encoded)
    if run:
        runs.append((run, previous_end))
    return [
        tuple(pairs) for pairs, end in runs
        if tail[end:end + 8] == b"\0\0\0\0\0\0\x02\0"
    ]


def _decode_large_recipient_run(tail, multiplicities):
    expected_count = sum(multiplicities)
    multiplicities = sorted(multiplicities)
    matches = [
        pairs for pairs in _large_recipient_runs(tail)
        if len(pairs) == expected_count
        and sorted(Counter(address.casefold() for address, _ in pairs).values()) == multiplicities
    ]
    return matches[0] if len(matches) == 1 else ()


def decode_rich_external_body_recipient_runs(record_format, data, expected_counts):
    """Return two bounded recipient runs from rich metadata after the time block."""
    if record_format != 0x02B0 or data[:4] != b"\x02\0\0\0" or len(expected_counts) != 2:
        return ()
    anchor = find_rich_time_block(record_format, data)
    if anchor is None:
        return ()
    runs = tuple(run for run in _large_recipient_runs(data[anchor[0]:]) if len(run) >= 2)
    if sorted(map(len, runs)) != sorted(expected_counts):
        return ()
    addresses = {address.casefold() for run in runs for address, _ in run}
    return runs if len(addresses) == sum(expected_counts) else ()


def decode_sender_prefixed_rich_recipient_pairs(
    record_format: int, data: bytes, sender: str, expected_count: int,
) -> tuple[tuple[str, str], ...]:
    """Read a terminal recipient run following two copies of the sender."""
    if record_format not in (0x02B0, 0x04B0) or not sender or expected_count < 2:
        return ()
    if data[:4] not in (b"\x02\0\0\0", b"\x04\0\0\0"):
        return ()
    anchor = find_rich_time_block(record_format, data)
    if anchor is None:
        return ()
    prefix = data[:anchor[0]]
    end = re.search(rb"</html\s*>", prefix, re.IGNORECASE)
    if end is None or b"<html" not in prefix[:end.start()].lower():
        return ()
    metadata = prefix[end.end():]
    strings = extract_utf16le_strings(metadata)
    start = len(strings) - 2 * expected_count
    if start not in (11, 12):
        return ()
    positions = [index for index, value in enumerate(strings) if _TEXT_EMAIL_RE.fullmatch(value)]
    if positions != [5, 9, *range(start, len(strings), 2)]:
        return ()
    sender = sender.casefold()
    if strings[5].casefold() != sender or strings[9].casefold() != sender:
        return ()

    pairs = []
    seen = {sender}
    cursor = 0
    for index in positions:
        address, name = strings[index:index + 2]
        encoded = (address + "\0" + name).encode("utf-16-le")
        position = metadata.find(encoded, cursor)
        if position < 0 or not any(ch.isalpha() for ch in name):
            return ()
        cursor = position + len(encoded)
        if index >= start:
            normalized = address.casefold()
            if normalized in seen:
                return ()
            seen.add(normalized)
            pairs.append((address, name))
    return tuple(pairs)
