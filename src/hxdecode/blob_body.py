"""Index rich HxStore blob bodies by exact message identity and timestamp."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from html import unescape
from pathlib import Path
import re
import struct

from hxdecode.blob import BlobDecode
from hxdecode.blob_mail import meeting_message_class
from hxdecode.body import (
    SECONDARY_BODY_HASH_OFFSETS, extract_html_body, has_closed_html, html_to_text, iter_repeated_body_hash_fields,
    message_id_candidates, read_efm_body,
)
from hxdecode.files import resolve_profile_file
from hxdecode.mail_scan import iter_mail_url_scan_metadata, parse_url_write_time
from hxdecode.mixed import decode_mixed_header
from hxdecode.extract import decode_rich_message_times, extract_dotnet_timestamp, extract_utf16le_strings


@dataclass(frozen=True, slots=True)
class BlobBody:
    offset: int
    html: str = field(repr=False)
    source_file: str | None = None


OUT_OF_OFFICE_CLASS = "IPM.Note.Rules.OofTemplate.Microsoft"


def rich_blob_message_class(prefix: int, strings: list[str]) -> str | None:
    if prefix == 4:
        return meeting_message_class(strings)
    if prefix in (2, 3) and "IPM.Note" in strings:
        return "IPM.Note"
    if prefix == 2 and strings and strings[0] == OUT_OF_OFFICE_CLASS:
        return OUT_OF_OFFICE_CLASS
    return None


def decode_local_mail_message_id(strings: list[str], *, allow_adjacent_pair: bool) -> str | None:
    """Identify the primary Internet Message-ID in the anchored local mail envelope."""
    candidates = message_id_candidates(strings)
    positions = [index for index, token in enumerate(strings) if token == "IPM.Note"]
    if len(candidates) == 1:
        identity, = candidates
        return identity if sum(identity in strings[index + 1:index + 3] for index in positions) == 1 else None
    if not allow_adjacent_pair or len(candidates) != 2 or any(strings.count(identity) != 1 for identity in candidates):
        return None
    anchors = [
        strings[index + 3] for index in positions
        if len(strings) > index + 3 and set(strings[index + 2:index + 4]) == candidates
        and strings[index + 1] not in candidates
    ]
    return anchors[0] if len(anchors) == 1 else None


_ENVELOPE_ADDRESS = re.compile(r"[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+")


def decode_prefix_three_mail_sender_address(payload: bytes, message_id: str) -> str | None:
    """Read the verified sender address from a prefix-three mail slot."""
    sender = decode_prefix_three_mail_sender(payload, message_id)
    return sender[0] if sender else None


def decode_prefix_three_mail_sender(payload: bytes, message_id: str) -> tuple[str, str | None] | None:
    """Read the sender address and any complete display name in a prefix-three slot."""
    if payload[:4] != b"\x03\0\0\0":
        return None
    fields = extract_utf16le_strings(payload)
    if fields.count(message_id) != 1:
        return None
    anchor = fields.index(message_id)
    classes = tuple(i - anchor for i, value in enumerate(fields) if value == "IPM.Note")
    addresses = tuple(i - anchor for i, value in enumerate(fields) if _ENVELOPE_ADDRESS.fullmatch(value))
    if len(classes) != 3 or (classes[:2], addresses) not in (
        ((-15, -11), (-6, 1)),
        ((-14, -10), (-5, 1)),
        ((-14, -10), (-5, -4, 1)),
    ):
        return None
    sender = fields[anchor + addresses[0]]
    if len(addresses) == 3 and fields[anchor + addresses[1]].casefold() != sender.casefold():
        return None
    if fields[anchor + 1].casefold() == sender.casefold():
        return None
    if (sender + "\0").encode("utf-16le") not in payload:
        return None
    name_index = anchor + addresses[-2] + 1
    name = fields[name_index]
    pair = ("\0".join(fields[name_index - 1:name_index + 1]) + "\0").encode("utf-16le")
    if (name in ("IPM.Note", "Normal", "Standard") or _ENVELOPE_ADDRESS.fullmatch(name)
            or not any(char.isalpha() for char in name) or pair not in payload):
        return sender, None
    return sender, name


def decode_prefix_zero_mail_subject(
    payload: bytes, message_id: str, *, strings: list[str] | None = None,
) -> str | None:
    """Read a repeated title from an address-delimited prefix-zero envelope."""
    if payload[:4] != bytes(4):
        return None
    fields = extract_utf16le_strings(payload) if strings is None else strings
    candidates = set()
    for pos in range(3, len(fields) - 3):
        if (fields[pos] != message_id or fields[pos - 1] != "IPM.Note"
                or not _ENVELOPE_ADDRESS.fullmatch(fields[pos - 3])):
            continue
        subject = fields[pos + 2]
        if not subject.strip() or subject != fields[pos + 3] or message_id_candidates([subject]):
            continue
        envelope = ("\0".join(fields[pos - 1:pos + 4]) + "\0").encode("utf-16le")
        if envelope in payload:
            candidates.add(subject)
    return candidates.pop() if len(candidates) == 1 else None


def decode_prefix_two_mail_subject(
    payload: bytes, message_id: str, *, strings: list[str] | None = None, network_id: str | None = None,
) -> str | None:
    """Read an address-delimited subject for an independently verified Message-ID."""
    if payload[:4] != b"\x02\0\0\0":
        return None
    fields = extract_utf16le_strings(payload) if strings is None else strings
    if fields.count(message_id) != 1:
        return None
    pos = fields.index(message_id)
    if pos < 7 or pos + 3 >= len(fields):
        return None
    padded = _decode_prefix_two_padded_title(payload, fields, pos, network_id)
    if padded is not None:
        return padded
    if not _ENVELOPE_ADDRESS.fullmatch(fields[pos - 7]):
        if not network_id or fields.count(network_id) != 1:
            return None
        leading_mail_layout = (
            pos == 7 and fields[0] == "IPM.Note" and fields[2] == network_id
            and _ENVELOPE_ADDRESS.fullmatch(fields[4])
        )
        later_mail_layout = (
            pos >= 9 and fields[pos - 9] == "IPM.Note" and fields[pos - 7] == network_id
            and _ENVELOPE_ADDRESS.fullmatch(fields[pos - 5])
        )
        if not (leading_mail_layout or later_mail_layout):
            return None
    return _decode_contiguous_prefix_two_title(payload, fields, pos)


def _decode_prefix_two_padded_title(
    payload: bytes, fields: list[str], pos: int, network_id: str | None,
) -> str | None:
    """Verify a repeated title whose two UTF-16 fields carry matching space padding."""
    sender_repeat = pos - 3
    subject = fields[pos + 2]
    if (not network_id or fields[:1] != ["IPM.Note"] or fields[2:3] != [network_id]
            or fields.count(network_id) != 1 or fields.count("IPM.Note") != 2
            or fields[pos - 1] != "IPM.Note" or sender_repeat < 6 or sender_repeat % 2 != 0
            or fields[4:6] != fields[sender_repeat:pos - 1]
            or not all(_ENVELOPE_ADDRESS.fullmatch(fields[index]) for index in range(4, sender_repeat, 2))
            or not subject.strip() or subject != fields[pos + 3]
            or subject in (network_id, *fields[4:6]) or message_id_candidates([subject])):
        return None
    envelope = ("\0".join([*fields[sender_repeat:pos + 2], subject + "   ", subject + "   "]) + "\0")
    return subject if envelope.encode("utf-16le") in payload else None


def decode_prefix_two_bounded_slot_subject(
    payload: bytes, message_id: str, network_id: str, *, strings: list[str],
) -> str | None:
    """Validate a complete doubled title inside the decoded prefix of an inline mail slot."""
    if (payload[:4] != b"\x02\0\0\0" or not network_id or strings[:1] != ["IPM.Note"]
            or strings[2:3] != [network_id] or strings.count(network_id) != 1
            or strings.count("IPM.Note") != 2 or strings.count(message_id) != 1):
        return None
    pos = strings.index(message_id)
    if (pos < 7 or pos % 2 == 0 or pos + 3 >= len(strings) or strings[pos - 1] != "IPM.Note"
            or not all(_ENVELOPE_ADDRESS.fullmatch(strings[index]) for index in range(4, pos - 1, 2))
            or strings[pos + 2] == network_id or _ENVELOPE_ADDRESS.fullmatch(strings[pos + 2])):
        return None
    envelope = ("\0".join(strings[pos - 1:pos + 4]) + "\0").encode("utf-16le")
    return _decode_contiguous_prefix_two_title(payload, strings, pos) if envelope in payload else None


def decode_prefix_two_dual_id_subject(
    payload: bytes, message_id: str, network_id: str, *, strings: list[str] | None = None,
) -> str | None:
    """Read the leading subject layout whose primary ID follows a second Internet ID."""
    if payload[:4] != b"\x02\0\0\0" or not network_id:
        return None
    fields = extract_utf16le_strings(payload) if strings is None else strings
    if (fields[:1] != ["IPM.Note"] or fields[2:3] != [network_id]
            or fields.count(network_id) != 1 or fields.count(message_id) != 1):
        return None
    pos = fields.index(message_id)
    if (pos not in (8, 10) or pos + 3 >= len(fields)
            or not message_id_candidates([fields[pos - 1]])
            or not all(_ENVELOPE_ADDRESS.fullmatch(fields[index]) for index in range(4, pos - 2, 2))):
        return None
    return _decode_contiguous_prefix_two_title(payload, fields, pos)


def decode_prefix_two_pre_id_subject(
    payload: bytes, message_id: str, network_id: str, *, strings: list[str] | None = None,
) -> str | None:
    """Read the subject before the primary ID in a doubled mail-class envelope."""
    if payload[:4] != b"\x02\0\0\0" or not network_id:
        return None
    fields = extract_utf16le_strings(payload) if strings is None else strings
    if (fields[:1] != ["IPM.Note"] or fields[2:3] != [network_id]
            or fields.count(network_id) != 1 or fields.count(message_id) != 1):
        return None
    pos = fields.index(message_id)
    classes = [index for index, value in enumerate(fields) if value == "IPM.Note"]
    if (len(classes) != 2 or pos - classes[1] not in (3, 4) or pos + 2 >= len(fields)
            or fields[pos + 1] != fields[pos + 2]):
        return None
    subject = fields[classes[1] + 2]
    if not subject.strip() or subject == network_id or message_id_candidates([subject]):
        return None
    tail = ("\0".join(fields[pos:pos + 3]) + "\0").encode("utf-16le")
    return subject if tail in payload else None


def _decode_contiguous_prefix_two_title(payload: bytes, fields: list[str], pos: int) -> str | None:
    subject = fields[pos + 2]
    if not subject.strip() or subject != fields[pos + 3] or message_id_candidates([subject]):
        return None
    envelope = ("\0".join(fields[pos:pos + 4]) + "\0").encode("utf-16le")
    return subject if envelope in payload else None


def decode_mixed_header_leading_primary_candidate(payload: bytes, record_id: int) -> str | None:
    """Read a leading primary candidate that still needs an independent body match."""
    header = decode_mixed_header(record_id, payload)
    if not header or header.object_name != "message_header":
        return None
    strings = extract_utf16le_strings(payload)
    if "IPM.Note" not in strings:
        return None
    index = strings.index("IPM.Note")
    fields = strings[index:index + 4]
    if len(fields) != 4 or decode_local_mail_message_id(fields, allow_adjacent_pair=True) != fields[3]:
        return None
    envelope = ("\0".join(fields) + "\0").encode("utf-16-le")
    marker = "IPM.Note\0".encode("utf-16-le")
    offset = payload.find(marker)
    if offset >= 0 and payload.startswith(envelope, offset) and payload.count(envelope) == 1:
        return fields[3]
    return None


def decode_rich_mail_identity_pair(payload: bytes, strings: list[str]) -> tuple[str, str] | None:
    """Read the two adjacent ID fields in the third rich mail envelope."""
    markers = [index for index, value in enumerate(strings) if value == "IPM.Note"]
    if len(markers) != 3:
        return None
    pair = strings[markers[-1] + 2:markers[-1] + 4]
    if len(pair) != 2 or decode_local_mail_message_id(strings, allow_adjacent_pair=True) != pair[1]:
        return None
    encoded = ("\0" + "\0".join(pair) + "\0").encode("utf-16-le")
    return (pair[0], pair[1]) if payload.count(encoded) == 1 else None


_RICH_TEXT_FIELD = re.compile(rb"(?:(?!\x00\x00)[\x00-\xff]{2}){1,2048}\x00\x00")


def decode_rich_mail_repeated_text(payload: bytes, network_id: str, message_id: str) -> str | None:
    """Decode repeated text in a rich envelope with two verified identities."""
    strings = extract_utf16le_strings(payload)
    classes = [index for index, value in enumerate(strings) if value == "IPM.Note"]
    if len(classes) != 2 or strings[classes[0] + 2:classes[0] + 3] != [network_id]:
        return None
    class_field = "IPM.Note\0".encode("utf-16-le")
    if payload.count(class_field) != 2:
        return None
    offset = payload.rfind(class_field) + len(class_field)
    fields = []
    for _ in range(4):
        match = _RICH_TEXT_FIELD.match(payload, offset)
        if match is None:
            return None
        try:
            fields.append(match.group()[:-2].decode("utf-16-le"))
        except UnicodeDecodeError:
            return None
        offset = match.end()
    first, second, text, repeated = fields
    if message_id not in (first, second) or text != repeated:
        return None
    if not text.strip() or text in (first, second, network_id, "IPM.Note"):
        return None
    return text if all(char.isprintable() for char in text) else None


def decode_rich_blob_record_id(blob: BlobDecode) -> int | None:
    """Read a rich mail blob's repeated internal ID for index corroboration."""
    data = blob.payload
    if blob.status != "decoded" or data is None or len(data) < 111:
        return None
    prefix = struct.unpack_from("<I", data)[0]
    if prefix not in (2, 3, 4):
        return None
    ident = struct.unpack_from("<I", data, 39)[0]
    if not ident or any(struct.unpack_from("<I", data, offset)[0] != ident for offset in (59, 67, 87, 107)):
        return None
    return ident if rich_blob_message_class(prefix, extract_utf16le_strings(data)) else None


def corroborate_rich_blob_envelope(payload, strings, message_id, received_at, *, message_class="IPM.Note"):
    """Check the ID position and the separate URL-scan clock in rich mail."""
    ids = message_id_candidates(strings)
    matches = 0
    for index, token in enumerate(strings):
        if token != message_class:
            continue
        for candidate in strings[index + 1:index + 3]:
            if candidate not in ids:
                break
            if candidate == message_id:
                matches += 1
    if matches != 1:
        return False
    observations = list(iter_mail_url_scan_metadata(payload))
    if len(observations) != 1:
        return False
    clock = parse_url_write_time(observations[0].url_write_time)
    return clock is not None and abs((clock.replace(tzinfo=timezone.utc) - received_at).total_seconds()) < 60


_MEETING_REFERENCE_PREFIX = "Standard Time\0".encode("utf-16-le")


def corroborate_rich_meeting_reference(payload: bytes, reference: str | None) -> bool:
    """Check the fixed-width calendar ID beside the rich meeting's timezone field."""
    if not reference or not re.fullmatch(r"[0-9A-Fa-f]{112}", reference):
        return False
    prefix = _MEETING_REFERENCE_PREFIX + reference.encode("ascii")
    return len(re.findall(re.escape(prefix) + rb".\x00", payload, re.DOTALL)) == 1


def decode_blob_body_reference(record_id: int, payload: bytes) -> int | None:
    """Read the rich body record ID from a validated mixed message header."""
    header = decode_mixed_header(record_id, payload)
    if header is None or header.object_name != "message_header" or len(payload) < 298:
        return None
    return struct.unpack_from("<I", payload, 294)[0] or None


def decode_repeated_body_reference(record_id: int, payload: bytes) -> int | None:
    """Read the alternate body reference only from a validated message header."""
    header = decode_mixed_header(record_id, payload)
    if header is None or header.object_name != "message_header" or len(payload) < 358:
        return None
    first = struct.unpack_from("<I", payload, 334)[0]
    second = struct.unpack_from("<I", payload, 354)[0]
    primary = struct.unpack_from("<I", payload, 294)[0]
    if first == second and first not in (0, record_id, header.account_root_id, primary):
        return first
    return None


class BlobBodyIndex:
    def __init__(self):
        self._external: dict[tuple[frozenset[str], datetime], set[tuple[int, Path]]] = {}
        self._bodies: dict[tuple[str, datetime], BlobBody | None] = {}

        self._offsets_by_times: dict[tuple[str, datetime, datetime], set[int]] = {}
        self._network_offsets_by_times: dict[tuple[str, datetime, datetime], set[int]] = {}
        self._network_only_offsets: dict[int, str | None] = {}
        self._offsets_by_identity: dict[tuple[str, datetime], set[int]] = {}
        self._secondary_hashes_by_offset: dict[int, frozenset[int]] = {}
        self._network_ids_by_offset: dict[int, frozenset[str]] = {}
        self._offsets_by_hash: dict[tuple[str, int], set[int]] = {}
        self._by_offset: dict[int, tuple[BlobBody, frozenset[str], datetime | None]] = {}

    def add(self, blob: BlobDecode):
        payload = blob.payload
        if blob.status != "decoded" or payload is None or len(payload) < 4:
            return
        # This profile's rich mail objects have these prefixes and a mail marker.
        prefix = struct.unpack_from("<I", payload)[0]
        if prefix not in (2, 3, 4):
            return
        html = extract_html_body(payload)
        if not html:
            return
        strings = extract_utf16le_strings(payload)
        ordinary = prefix in (2, 3) and "IPM.Note" in strings
        meeting = meeting_message_class(strings) if prefix == 4 else None
        note_subtype = prefix == 2 and any(re.fullmatch(r"IPM\.Note(?:\.[A-Za-z0-9_-]+)+", value) for value in strings)
        if not ordinary and not (meeting or note_subtype):
            return
        message_ids = message_id_candidates(strings)
        when = extract_dotnet_timestamp(payload)
        if not message_ids:
            return
        candidate = BlobBody(blob.offset, html)
        if not ordinary:
            self._network_only_offsets[blob.offset] = meeting
        self._by_offset[blob.offset] = (candidate, message_ids, when)
        times = decode_rich_message_times(0x02B0, payload)
        if times and times.sent_at and times.received_at and times.sent_at != times.received_at:
            for message_id in message_ids:
                times_key = message_id, times.sent_at, times.received_at
                self._network_offsets_by_times.setdefault(times_key, set()).add(blob.offset)
                if ordinary:
                    self._offsets_by_times.setdefault(times_key, set()).add(blob.offset)
        if has_closed_html(html):
            keys = [key for _, key in iter_repeated_body_hash_fields(payload, meeting_blob=meeting is not None)]
            for message_id in message_ids:
                for key in keys:
                    if keys.count(key) == 1:
                        self._offsets_by_hash.setdefault((message_id, key), set()).add(blob.offset)
            self._network_ids_by_offset[blob.offset] = frozenset(
                value.lower() for value in strings
                if re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value)
            )
            secondary = [struct.unpack_from("<i", payload, offset)[0]
                         for offset in SECONDARY_BODY_HASH_OFFSETS if offset + 4 <= len(payload)]
            self._secondary_hashes_by_offset[blob.offset] = frozenset(
                key for key in secondary if key and key not in keys and secondary.count(key) == 1
            )
        if when is None or not ordinary:
            return
        for message_id in message_ids:
            self._offsets_by_identity.setdefault((message_id, when), set()).add(blob.offset)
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

    def add_external_references(self, blob: BlobDecode, profile: Path):
        payload = blob.payload
        if (blob.status != "decoded" or payload is None or len(payload) < 4
                or struct.unpack_from("<I", payload)[0] not in (2, 3)
                or "EFMData".encode("utf-16-le") not in payload):
            return
        strings = extract_utf16le_strings(payload)
        if "IPM.Note" not in strings:
            return
        ids = message_id_candidates(strings)
        when = extract_dotnet_timestamp(payload)
        if not ids or when is None:
            return
        for value in strings:
            if not value.endswith(".dat"):
                continue
            path = resolve_profile_file(profile, value, "EFMData")
            if path:
                self._external.setdefault((ids, when), set()).add((blob.offset, path))

    def resolve_external_preview(
        self, profile: Path, header_ids: frozenset[str], display_time: datetime,
        preview: str, confirmed_message_id: str | None,
    ) -> BlobBody | None:
        """Match an explicit external body path to an exact header identity and preview."""
        prefix = " ".join(unescape(preview).split()).casefold()
        if len(prefix) < 40 or (confirmed_message_id and confirmed_message_id not in header_ids):
            return None
        candidates = {}
        for offset, path in sorted(self._external.get((header_ids, display_time), ())):
            html = read_efm_body(path)
            if html and has_closed_html(html):
                candidates.setdefault(html, BlobBody(offset, html, str(path.relative_to(profile.resolve()))))
        if len(candidates) != 1:
            return None
        body = next(iter(candidates.values()))
        return body if _matches_preview(body.html, prefix) else None

    def resolve(self, confirmed_message_id: str, display_time: datetime) -> BlobBody | None:
        """Return a body only for an independently corroborated message identity."""
        return self._bodies.get((confirmed_message_id, display_time))

    def resolve_by_body_hash(self, message_id: str, observed_key: str, preview: str) -> BlobBody | None:
        """Require a unique complete body with the confirmed ID, key, and preview."""
        prefix = " ".join(unescape(preview).split()).casefold()
        if len(prefix) < 40 or not re.fullmatch(r"-?[0-9]{1,10}", observed_key):
            return None
        offsets = set(self._offsets_by_hash.get((message_id, int(observed_key)), ()))
        offsets.difference_update(self._network_only_offsets)
        return self._match_preview(offsets, frozenset({message_id}), preview, message_id)

    def resolve_network_body(
        self, message_id: str, network_id: str, observed_key: str,
        display_at: datetime | None, sent_at: datetime, received_at: datetime,
        *, indexed_offsets: set[int] | None = None, message_class: str | None = None,
    ) -> BlobBody | None:
        """Require exact IDs, send and receive times, and a hash for one complete body.

        A uniquely corroborated index target can supply the additional
        reference for an ordinary mail blob that lacks a display timestamp.
        """
        if not re.fullmatch(r"-?[0-9]{1,10}", observed_key):
            return None
        key = int(observed_key)
        offsets = self._network_offsets_by_times.get((message_id, sent_at, received_at), set())
        if indexed_offsets is not None:
            if len(indexed_offsets) != 1:
                return None
            offsets = offsets & indexed_offsets
        paired = self._offsets_by_hash.get((message_id, key), ())
        candidates = {}
        for offset in sorted(offsets):
            meeting = self._network_only_offsets.get(offset)
            if meeting is not None and meeting != message_class:
                continue
            if network_id not in self._network_ids_by_offset.get(offset, ()):
                continue
            if offset not in paired and (indexed_offsets is not None or key not in self._secondary_hashes_by_offset.get(offset, ())):
                continue
            body, _, when = self._by_offset[offset]
            if (when is not None and when == display_at) or (
                when is None and indexed_offsets is not None and offset not in self._network_only_offsets
            ):
                candidates.setdefault(body.html, body)
        return next(iter(candidates.values())) if len(candidates) == 1 else None

    def resolve_referenced_meeting_body(
        self, offset: int, message_class: str, message_id: str,
        display_at: datetime, sent_at: datetime, received_at: datetime, preview: str,
    ) -> BlobBody | None:
        """Verify a uniquely referenced meeting body against its header and preview."""
        if not message_class.startswith("IPM.Schedule.") or self._network_only_offsets.get(offset) != message_class:
            return None
        if offset not in self._network_offsets_by_times.get((message_id, sent_at, received_at), ()):
            return None
        body, message_ids, when = self._by_offset[offset]
        if when != display_at or message_ids != {message_id} or not has_closed_html(body.html):
            return None
        phrase = " ".join(unescape(preview).casefold().split())
        if len(phrase) < 80:
            return None
        full = " ".join(unescape(html_to_text(body.html)).casefold().split())
        return body if f" {phrase} " in f" {full} " else None

    def resolve_repeated_reference(
        self, offsets: set[int], message_id: str, preview: str,
    ) -> BlobBody | None:
        """Verify a repeated body reference with a sole matching ID and exact preview prefix."""
        if len(offsets) != 1:
            return None
        offset = next(iter(offsets))
        candidate = self._by_offset.get(offset)
        if candidate is None or offset in self._network_only_offsets:
            return None
        body, ids, _ = candidate
        prefix = " ".join(unescape(preview).casefold().split())
        if ids != {message_id} or not has_closed_html(body.html) or len(prefix) < 40:
            return None
        full = " ".join(unescape(html_to_text(body.html)).casefold().split())
        return body if full.startswith(prefix) else None

    def resolve_indexed(
        self, offsets: set[int], display_time: datetime | None, confirmed_message_id: str | None,
        header_message_ids: frozenset[str] = frozenset(), preview: str = "",
    ) -> BlobBody | None:
        """Require a unique verified address with timestamp or exact identity and preview evidence."""
        if len(offsets) != 1:
            return None
        offset = next(iter(offsets))
        candidate = self._by_offset.get(offset)
        if candidate is None or offset in self._network_only_offsets:
            return None
        body, message_ids, when = candidate
        if confirmed_message_id and confirmed_message_id not in message_ids:
            return None
        if len(message_ids) > 1 and not message_ids.issubset(header_message_ids):
            return None
        if not has_closed_html(body.html):
            return None
        if display_time is not None and display_time == when:
            return body
        prefix = " ".join(unescape(preview).split()).casefold()
        if message_ids == header_message_ids and len(prefix) >= 40 and _matches_preview(body.html, prefix):
            return body
        return None

    def resolve_preview(
        self, header_ids: frozenset[str], display_time: datetime, preview: str,
        confirmed_message_id: str | None = None,
    ) -> BlobBody | None:
        """Corroborate a unique complete body with identity, time, and preview."""
        offsets = set().union(*(self._offsets_by_identity.get((mid, display_time), ()) for mid in header_ids))
        return self._match_preview(offsets, header_ids, preview, confirmed_message_id)

    def resolve_by_message_times(
        self, header_ids: frozenset[str], sent_at: datetime, received_at: datetime,
        preview: str, confirmed_message_id: str, *, display_time: datetime | None = None,
    ) -> BlobBody | None:
        """Require exact identity and times, with a third timestamp for shorter previews."""
        if confirmed_message_id not in header_ids or sent_at == received_at:
            return None
        prefix = " ".join(unescape(preview).split()).casefold()
        if len(prefix) < 24 or (len(prefix) < 40 and display_time is None):
            return None
        offsets = self._offsets_by_times.get((confirmed_message_id, sent_at, received_at), ())
        candidates = {}
        for offset in sorted(offsets):
            body, _, when = self._by_offset[offset]
            if len(prefix) < 40 and when != display_time:
                continue
            if has_closed_html(body.html) and _matches_preview(body.html, prefix):
                candidates.setdefault(body.html, body)
        return next(iter(candidates.values())) if len(candidates) == 1 else None

    def _match_preview(self, offsets, header_ids, preview, confirmed_message_id):
        prefix = " ".join(unescape(preview).split()).casefold()
        if len(prefix) < 40:
            return None
        candidates = {}
        for offset in sorted(offsets):
            body, body_ids, _ = self._by_offset[offset]
            if not body_ids.issubset(header_ids) or (confirmed_message_id and confirmed_message_id not in body_ids):
                continue
            candidates.setdefault(body.html, body)
        if len(candidates) != 1:
            return None
        body = next(iter(candidates.values()))
        if not has_closed_html(body.html):
            return None
        return body if _matches_preview(body.html, prefix) else None


def _matches_preview(html: str, prefix: str) -> bool:
    body_text = " ".join(unescape(html_to_text(html)).split()).casefold()
    if body_text.startswith(prefix):
        return True

    # Preview rendering and HTML extraction can place whitespace at
    # different boundaries, particularly around inline tags and cells.
    compact_prefix = "".join(prefix.split())
    if len(compact_prefix) >= 40 and "".join(body_text.split()).startswith(compact_prefix):
        return True
    return False
