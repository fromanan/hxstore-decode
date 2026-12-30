"""Email body extraction from HxStore records.

Provides functions to extract HTML and plain-text email bodies from
decompressed record data, link records via message-IDs, and resolve
bodies from EFMData gzip files on disk.
"""

from __future__ import annotations

import gzip
import re
import struct
import zlib
from dataclasses import dataclass
from datetime import datetime
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from typing import Iterator
from urllib.parse import unquote

from hxdecode.blob import decode_prefix_one_record_id
from hxdecode.constants import MSG_DATA_ID_OFFSETS
from hxdecode.decompress import decode_store_record
from hxdecode.extract import (
    DOTNET_SENTINEL, MessageTimes, decode_datetime_ticks, decode_rich_message_times,
    extract_dotnet_timestamp, extract_email_fields, extract_utf16le_strings,
)
from hxdecode.files import resolve_profile_file
from hxdecode.parser import HxStoreFile


@dataclass
class EmailBody:
    """Extracted email body content."""

    record_id: int
    html: str
    text: str
    source: str  # "inline", "messagedata", "sibling", "efmdata", or "preview"
    source_file: str | None = None
    source_offset: int | None = None
    sync_identity: str | None = None


# Formats that carry inline HTML bodies
_HTML_FORMATS = {0x03B0, 0x03B1, 0x310F4, 0x30FF1}
_HTML_START = re.compile(rb"<html(?=[\s>])", re.IGNORECASE)
_HTML_END = re.compile(rb"</html\s*>", re.IGNORECASE)


_MESSAGE_ID = re.compile(r"<[^<>\s@]+@[^<>\s@]+>")


def message_id_candidates(strings: list[str]) -> frozenset[str]:
    return frozenset(value for value in strings if _MESSAGE_ID.fullmatch(value))


def message_id_candidate(strings: list[str]) -> str | None:
    candidates = message_id_candidates(strings)
    return next(iter(candidates)) if len(candidates) == 1 else None


SECONDARY_BODY_HASH_OFFSETS = (1675, 2445)


def iter_repeated_body_hash_fields(payload: bytes, *, meeting_blob: bool = False):
    """Yield offsets and signed keys from duplicated hash fields in rich layouts."""
    offsets = (1671, 2441, 2449, 2457)
    if meeting_blob and payload.startswith(b"\x04\x00\x00\x00"):
        offsets += (1687, 2344, 2350)
    for offset in offsets:
        if offset + 8 <= len(payload):
            first, second = struct.unpack_from("<ii", payload, offset)
            if first and first == second:
                yield offset, first


def corroborate_body_hash_offset(
    record_format: int, payload: bytes, observed_key: str | None, *,
    network_id_matches: bool = False, meeting_blob: bool = False,
    exact_message_times: bool = False,
) -> int | None:
    """Return a unique matching field in the observed 0x02B0 layouts."""
    if record_format != 0x02B0 or not observed_key or not re.fullmatch(r"-?[0-9]{1,10}", observed_key):
        return None
    value = int(observed_key)
    if not -(2**31) <= value < 2**31:
        return None
    offsets = [
        offset for offset, key in iter_repeated_body_hash_fields(
            payload, meeting_blob=meeting_blob and network_id_matches,
        )
        if key == value
    ]
    if not offsets and value:
        expected = struct.pack("<i", value)
        if network_id_matches:
            offsets = [offset for offset in SECONDARY_BODY_HASH_OFFSETS if payload[offset:offset + 4] == expected]
        elif exact_message_times and payload.startswith(b"\x02\x00\x00\x00") and payload[1675:1679] == expected:
            offsets = [1675]
    return offsets[0] if len(offsets) == 1 else None


def inline_image_content_id(source: str | None) -> str | None:
    if not source or source[:4].casefold() != "cid:":
        return None
    content_id = unquote(source[4:]).removeprefix("<").removesuffix(">")
    if 0 < len(content_id) <= 512 and not re.search(r"[<>\s\x00-\x1f\x7f]", content_id):
        return content_id
    return None


class _InlineImageReferences(HTMLParser):
    def __init__(self):
        super().__init__()
        self.sources: dict[str, str] = {}

    def handle_starttag(self, tag, attrs):
        if tag != "img":
            return
        for name, value in attrs:
            if name == "src" and (content_id := inline_image_content_id(value)):
                self.sources[value] = content_id


def extract_inline_image_sources(html: str) -> dict[str, str]:
    """Map explicit image sources to validated content IDs without resolving URLs."""
    if "cid:" not in html.casefold():
        return {}
    parser = _InlineImageReferences()
    parser.feed(html)
    parser.close()
    return parser.sources


def extract_inline_image_content_ids(html: str) -> frozenset[str]:
    """Return explicit CID references from image sources without resolving any URLs."""
    return frozenset(extract_inline_image_sources(html).values())


def extract_html_body(decompressed: bytes) -> str | None:
    """Extract the HTML body from decompressed record data.

    Returns the HTML string, or None if no HTML body is found.
    """
    start = _HTML_START.search(decompressed)
    if start is None:
        return None

    end = _HTML_END.search(decompressed, start.start())
    if end is not None:
        return decompressed[start.start():end.end()].decode("utf-8", errors="replace")
    # A partial body can be followed by binary record fields.
    return decompressed[start.start():].split(b"\0", 1)[0].decode("utf-8", errors="replace")


def extract_unique_closed_html(decompressed: bytes) -> str | None:
    """Return a closed document if every HTML block is byte-identical."""
    first = None
    previous_end = 0
    for start in _HTML_START.finditer(decompressed):
        if start.start() < previous_end:
            return None
        end = _HTML_END.search(decompressed, start.end())
        if end is None:
            return None
        previous_end = end.end()
        block = decompressed[start.start():previous_end]
        if first is not None and block != first:
            return None
        first = block
    return first.decode("utf-8", errors="replace") if first is not None else None


def has_closed_html(html: str) -> bool:
    """Report whether the recovered HTML has an outer closing tag."""
    return re.search(r"</html\s*>\s*$", html, re.IGNORECASE) is not None


def html_to_text(html: str) -> str:
    """Simple HTML-to-text conversion by stripping tags."""
    text = re.sub(r"<style[^>]*>.*?</style>", "", html, flags=re.DOTALL)
    text = re.sub(r"<script[^>]*>.*?</script>", "", text, flags=re.DOTALL)
    text = re.sub(r"<br\s*/?>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"</p>", "\n\n", text, flags=re.IGNORECASE)
    text = re.sub(r"</div>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"&nbsp;", " ", text)
    text = re.sub(r"&amp;", "&", text)
    text = re.sub(r"&lt;", "<", text)
    text = re.sub(r"&gt;", ">", text)
    text = re.sub(r"&quot;", '"', text)
    text = re.sub(r"&#39;", "'", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def extract_body_preview(utf16_strings: list[str], format_type: int) -> str:
    """Extract the body preview text from UTF-16LE strings.

    The body preview is a short plain-text excerpt stored in the record.
    """
    if "IPM.Note" not in utf16_strings:
        return ""

    ipm_idx = utf16_strings.index("IPM.Note")
    after = utf16_strings[ipm_idx + 1:]

    if format_type in (0x03B0, 0x03B1):
        # After 2nd IPM.Note: msg_ids -> body_preview -> subject
        ipm_positions = [i for i, s in enumerate(utf16_strings) if s == "IPM.Note"]
        if len(ipm_positions) >= 2:
            after2 = utf16_strings[ipm_positions[1] + 1:]
            pos = 0
            for s in after2:
                if s.startswith("<") and "@" in s:
                    pos += 1
                else:
                    break
            remaining = after2[pos:]
            if remaining:
                return remaining[0]
    elif format_type == 0x0191:
        # IPM.Note -> sender_email -> sender_email -> body_preview
        if len(after) >= 3:
            return after[2]
    else:
        # 0x10013: IPM.Note -> msg_ids -> body_preview
        pos = 0
        for s in after:
            if s.startswith("<") and "@" in s:
                pos += 1
            else:
                break
        remaining = after[pos:]
        if remaining:
            preview = remaining[0]
            if format_type in (0x104F5, 0x104FD, 0x108F1) and preview == extract_email_fields(utf16_strings, format_type)[2]:
                return ""
            return preview

    return ""


class BodyIndex:
    """Index for efficient email body lookup.

    Builds an in-memory index mapping message-IDs to records
    with HTML bodies, enabling cross-record body resolution.
    """

    def __init__(self, store: HxStoreFile) -> None:
        self._store = store
        self._all_records: dict[int, tuple[int, bytes, list[str]]] = {}
        self._physical_offsets: dict[int, int] = {}
        self._complete_offsets: dict[int, int] = {}
        self._html_by_rid: dict[int, str] = {}
        self._efm_by_rid: dict[int, list[Path]] = {}
        self._rids_by_msgid: dict[str, list[int]] = {}
        self._built = False

    def build(self) -> None:
        """Scan all records and build the body index."""
        if self._built:
            return

        profile_dir = self._store.path.parent
        ambiguous_ids: set[int] = set()

        for rec in self._store.iter_data_records():
            if len(rec.raw_data) < 12:
                continue
            raw_ft = struct.unpack_from("<I", rec.raw_data, 8)[0]
            rid, decompressed, status = decode_store_record(self._store, rec)
            if status in ("declared_length", "recovered_slot_tail"):
                self._complete_offsets.setdefault(rid, rec.slot_header.file_offset)
            utf16 = extract_utf16le_strings(decompressed)
            previous = self._all_records.get(rid)
            if rid in ambiguous_ids:
                continue
            if previous is not None:
                if previous[:2] != (raw_ft, decompressed):
                    del self._all_records[rid]
                    self._physical_offsets.pop(rid, None)
                    ambiguous_ids.add(rid)
                continue
            self._all_records[rid] = raw_ft, decompressed, utf16
            self._physical_offsets[rid] = rec.slot_header.file_offset

        for rid, (raw_ft, decompressed, utf16) in self._all_records.items():
            if "IPM.Note" in utf16 or raw_ft in _HTML_FORMATS:
                html = extract_html_body(decompressed)
                if html:
                    self._html_by_rid[rid] = html
                message_id = message_id_candidate(utf16)
                if message_id:
                    self._rids_by_msgid.setdefault(message_id, []).append(rid)

            # Use the path stored in the record, including its account directory.
            for value in utf16:
                if not value.endswith(".dat"):
                    continue
                path = resolve_profile_file(profile_dir, value, "EFMData")
                if path is not None and path.is_file():
                    paths = self._efm_by_rid.setdefault(rid, [])
                    if path not in paths:
                        paths.append(path)

        self._built = True

    def get_body(self, record_id: int) -> EmailBody | None:
        """Get the best available body for a record.

        Prefer content attached directly to the record. Cross-record links
        require unambiguous identifiers and a single recovered body.
        """
        self.build()
        entry = self._all_records.get(record_id)
        if entry is None:
            return None

        raw_ft, decompressed, utf16 = entry
        inline = self._html_by_rid.get(record_id)
        if inline:
            return EmailBody(record_id, inline, html_to_text(inline), "inline",
                             source_offset=self._physical_offsets[record_id])

        external = self._external_body(record_id)
        if external:
            return external

        if raw_ft == 0x10013:
            linked = self._message_data_body(record_id, decompressed, utf16)
            if linked:
                return linked

        candidate = message_id_candidate(utf16)
        if candidate:
            siblings = []
            for sibling_id in self._rids_by_msgid.get(candidate, ()):
                if sibling_id == record_id:
                    continue
                html = self._html_by_rid.get(sibling_id)
                if html:
                    siblings.append(EmailBody(sibling_id, html, html_to_text(html), "sibling"))
                else:
                    body = self._external_body(sibling_id)
                    if body:
                        siblings.append(body)
            if len({body.html for body in siblings}) == 1:
                chosen = siblings[0]
                if len(siblings) == 1 and chosen.source == "sibling":
                    chosen.source_offset = self._physical_offsets[chosen.record_id]
                return chosen

        preview = extract_body_preview(utf16, raw_ft)
        if preview:
            return EmailBody(record_id, "", preview, "preview")
        return None

    def get_referenced_slot_body(self, target: int, message_id: str) -> EmailBody | None:
        """Require a complete, unambiguous slot with the same exact message ID."""
        self.build()
        entry = self._all_records.get(target)
        if target not in self._complete_offsets or entry is None or not message_id:
            return None
        _, payload, strings = entry
        if message_id_candidates(strings) != {message_id}:
            return None
        html = extract_unique_closed_html(payload)
        if not html or not (text := html_to_text(html)):
            return None
        return EmailBody(target, html, text, "messagedata", source_offset=self._complete_offsets[target])

    def get_timed_referenced_slot_body(
        self, target: int, display: datetime | None, times: MessageTimes | None,
        preview: str, message_id: str | None, *, corroborated_ids: frozenset[str] = frozenset(),
    ) -> EmailBody | None:
        """Resolve a complete 0x0290 target using independent preview and clock agreement."""
        self.build()
        entry = self._all_records.get(target)
        if entry is None or target not in self._complete_offsets or not display:
            return None
        record_format, payload, strings = entry
        if record_format != 0x0290 or extract_dotnet_timestamp(payload) != display:
            return None
        target_times = decode_rich_message_times(record_format, payload)
        identities = message_id_candidates(strings)
        source = "timed_referenced_slot"
        sync_identity = None
        if times and times.sent_at and times.received_at and target_times == times:
            if identities and message_id not in identities:
                return None
        else:
            if times and target_times and any(
                left and right and left != right
                for left, right in ((times.sent_at, target_times.sent_at), (times.received_at, target_times.received_at))
            ):
                return None
            matches = identities & corroborated_ids
            if len(matches) != 1 or (message_id and message_id not in matches):
                return None
            from hxdecode.blob_body import decode_local_mail_message_id

            target_primary = decode_local_mail_message_id(strings, allow_adjacent_pair=True)
            if target_primary and target_primary not in matches:
                return None
            source = "sync_display_referenced_slot"
            sync_identity = next(iter(matches))

        html = extract_unique_closed_html(payload)
        if not html or not (text := html_to_text(html)):
            return None
        phrase = " ".join(unescape(preview).casefold().split())
        if len(phrase) < 40 or not " ".join(unescape(text).casefold().split()).startswith(phrase):
            return None
        return EmailBody(target, html, text, source, source_offset=self._complete_offsets[target],
                         sync_identity=sync_identity)

    def _message_data_body(self, record_id: int, data: bytes, strings: list[str]) -> EmailBody | None:
        source_message_id = message_id_candidate(strings)
        if not source_message_id:
            return None
        candidates = {}
        for offset in MSG_DATA_ID_OFFSETS:
            if offset + 4 > len(data):
                continue
            data_id = struct.unpack_from("<I", data, offset)[0]
            if data_id == record_id or data_id not in self._html_by_rid:
                continue
            target_format, _, target_strings = self._all_records[data_id]
            if target_format not in _HTML_FORMATS:
                continue
            # Require agreement from an independently recovered identifier.
            if source_message_id == message_id_candidate(target_strings):
                candidates[data_id] = self._html_by_rid[data_id]
        if len(candidates) == 1:
            target, html = next(iter(candidates.items()))
            return EmailBody(target, html, html_to_text(html), "messagedata",
                             source_offset=self._physical_offsets[target])
        return None

    def _external_body(self, record_id: int) -> EmailBody | None:
        candidate = None
        for path in self._efm_by_rid.get(record_id, ()):
            html = read_efm_body(path)
            if not html:
                continue
            if candidate is None:
                candidate = EmailBody(record_id, html, html_to_text(html), "efmdata",
                                      path.relative_to(self._store.path.parent.resolve()).as_posix())
            elif html != candidate.html:
                return None
        return candidate

    def iter_bodies(self) -> Iterator[tuple[int, EmailBody]]:
        """Yield (record_id, EmailBody) for all email records."""
        self.build()
        for rid, (_, _, utf16) in self._all_records.items():
            if "IPM.Note" not in utf16:
                continue
            body = self.get_body(rid)
            if body:
                yield rid, body


def read_efm_body(path: Path) -> str | None:
    """Read and decompress an EFMData gzip file."""
    try:
        with gzip.open(path, "rb") as f:
            # Keep the viewer responsive if an external payload is corrupt.
            max_bytes = 32 * 1024 * 1024
            data = f.read(max_bytes + 1)
    except (OSError, EOFError, zlib.error):
        return None
    if len(data) > max_bytes:
        return None
    return extract_html_body(data)


@dataclass(frozen=True, slots=True)
class QuotedMessageHeader:
    sender: str
    sent: str
    to: str
    subject: str
    cc: str | None = None
    bcc: str | None = None


_QUOTED_MESSAGE_HEADER = re.compile(
    r"^[ \t]*From:[ \t]*(?P<sender>[^\r\n]+)\r?\n"
    r"[ \t]*(?:Sent|Date):[ \t]*(?P<sent>[^\r\n]+)\r?\n"
    r"[ \t]*To:[ \t]*(?P<to>[^\r\n]+)\r?\n"
    r"(?:[ \t]*Cc:[ \t]*(?P<cc>[^\r\n]+)\r?\n)?"
    r"(?:[ \t]*Bcc:[ \t]*(?P<bcc>[^\r\n]+)\r?\n)?"
    r"[ \t]*Subject:[ \t]*(?P<subject>[^\r\n]+)",
    re.IGNORECASE | re.MULTILINE,
)


def iter_quoted_message_headers(text: str) -> Iterator[QuotedMessageHeader]:
    """Read consecutive header fields quoted in a message body."""
    for match in _QUOTED_MESSAGE_HEADER.finditer(text):
        values = {name: value.strip() or None if value else None for name, value in match.groupdict().items()}
        if all(values[name] for name in ("sender", "sent", "to", "subject")):
            yield QuotedMessageHeader(**values)


def iter_efm_body_reference_locations(profile: Path, payload: bytes) -> Iterator[tuple[Path, int, int]]:
    """Yield a contained EFMData path and its first literal byte span."""
    if b"E\0F\0M\0D\0a\0t\0a\0" not in payload:
        return
    references = {}
    for value in set(extract_utf16le_strings(payload)):
        if not value.endswith(".dat"):
            continue
        path = resolve_profile_file(profile, value, "EFMData")
        if path is None:
            continue
        encoded = value.encode("utf-16-le")
        offset = payload.find(encoded)
        if offset < 0:
            continue
        span = offset, offset + len(encoded)
        if path not in references or span < references[path]:
            references[path] = span
    for path, (start, end) in sorted(references.items(), key=lambda entry: entry[1]):
        yield path, start, end


def iter_efm_body_references(profile: Path, payload: bytes) -> Iterator[Path]:
    """Yield contained EFMData paths without assigning them to mail records."""
    for path, _, _ in iter_efm_body_reference_locations(profile, payload):
        yield path


@dataclass(frozen=True, slots=True)
class BatchMailPreview:
    offset: int
    message_id: str
    preview: str
    subject: str
    sender_address: str
    sender_name: str
    bracketed_time_offset: int | None = None
    bracketed_at: datetime | None = None
    earlier_at: datetime | None = None
    adjacent_at: datetime | None = None


_BATCH_SENDER = re.compile(r"[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+")
_BATCH_ENVELOPE_PADDING = 1740


def iter_batch_mail_previews(record_format: int, payload: bytes) -> Iterator[BatchMailPreview]:
    """Read the observed repeated preview entries in rich 0x106F0 slots."""
    if record_format != 0x106F0:
        return
    strings = extract_utf16le_strings(payload)
    seen_offsets = set()
    for marker, mid, preview, subject, repeated, address, name in zip(
        strings, strings[1:], strings[2:], strings[3:], strings[4:], strings[5:], strings[6:],
    ):
        if (
            marker != "IPM.Note" or not _MESSAGE_ID.fullmatch(mid)
            or not subject or subject != repeated or not _BATCH_SENDER.fullmatch(address)
        ):
            continue
        envelope = "\0".join((marker, mid, preview, subject, repeated)).encode("utf-16-le")
        sender = (address + "\0" + name + "\0").encode("utf-16-le")
        for match in re.finditer(re.escape(envelope), payload):
            offset = match.start()
            if offset not in seen_offsets and payload.startswith(sender, match.end() + _BATCH_ENVELOPE_PADDING):
                seen_offsets.add(offset)
                anchor = match.end() + 319
                times = None
                if payload.startswith(DOTNET_SENTINEL, anchor):
                    times = decode_rich_message_times(record_format, payload[anchor:anchor + 560])
                if times and times.received_at and times.sent_at and times.sent_at <= times.received_at:
                    adjacent = decode_datetime_ticks(struct.unpack_from("<Q", payload, anchor + 96)[0])
                    yield BatchMailPreview(offset, mid, preview, subject, address, name,
                                           anchor + 8, times.received_at, times.sent_at, adjacent)
                else:
                    yield BatchMailPreview(offset, mid, preview, subject, address, name)


def _decode_compact_folder_time_fields(payload: bytes, anchor: int):
    if (anchor + 464 > len(payload) or payload[anchor:anchor + 8] != DOTNET_SENTINEL
            or payload[anchor + 16:anchor + 24] != DOTNET_SENTINEL):
        return None
    ticks, = struct.unpack_from("<Q", payload, anchor + 8)
    if payload[anchor + 8:anchor + 16] != payload[anchor + 456:anchor + 464]:
        return None
    timestamp = decode_datetime_ticks(ticks)
    folder, zero, tag, root = struct.unpack_from("<IIII", payload, anchor + 316)
    encoded_root = payload[anchor + 328:anchor + 332]
    if (timestamp is None or zero or tag != 2 or not folder or not root or folder == root
            or payload[anchor - 24:anchor - 20] != encoded_root or payload[anchor - 8:anchor - 4] != encoded_root):
        return None
    ids = []
    for offsets in ((-36, -16, 364, 392), (76, 96, 124, 144, 172, 192, 268, 288)):
        fields = {struct.unpack_from("<I", payload, anchor + at)[0] for at in offsets}
        value = next(iter(fields)) if len(fields) == 1 and not fields.intersection({0, root, folder}) else None
        ids.append(value)
    return timestamp, root, folder, *ids


def iter_compact_folder_time_entries(record_format: int, payload: bytes, *, record_id=None):
    """Read repeated clock, folder and references in leading and embedded compact entries."""
    if record_format not in (0x104F5, 0x108F1) or payload[:4] != b"\x01\0\0\0":
        return
    marker = "IPM.Note".encode("utf-16-le")
    if record_id and decode_prefix_one_record_id(payload) == record_id and not payload.startswith(marker, 64):
        fields = _decode_compact_folder_time_fields(payload, 311)
        if fields and all(fields[-2:]):
            yield 0, *fields
    for match in re.finditer(re.escape(marker), payload):
        fields = _decode_compact_folder_time_fields(payload, match.start() + 247)
        if fields:
            yield match.start(), *fields


OPEN_BODY_FRAGMENT_END = 0xFFFFFFFF


def resolve_body_fragment_bounds(html, bounds):
    """Resolve observed UTF-16 boundaries against a matching unmodified HTML body."""
    encoded = html.encode("utf-16-le")
    resolved = []
    previous_end = 0
    for index, (start, end) in enumerate(bounds):
        if end == OPEN_BODY_FRAGMENT_END:
            if index != len(bounds) - 1:
                return None
            end = len(encoded) // 2
        if not previous_end <= start <= end <= len(encoded) // 2:
            return None
        try:
            first = len(encoded[:start * 2].decode("utf-16-le"))
            last = len(encoded[:end * 2].decode("utf-16-le"))
        except UnicodeDecodeError:
            return None
        for offset in (first, last):
            if offset not in (0, len(html)) and html[offset] != "<" and html[offset - 1] != ">":
                return None
        resolved.append((first, last))
        previous_end = end
    return tuple(resolved)
