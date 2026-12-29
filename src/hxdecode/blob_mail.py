"""Identify independently corroborated mail headers carried in HxStore blobs."""

from dataclasses import dataclass
from datetime import datetime
import hashlib
import re
import struct

from hxdecode.blob import BlobDecode, decode_repeated_blob_record_id
from hxdecode.body import extract_html_body, extract_unique_closed_html, has_closed_html, message_id_candidates
from hxdecode.extract import (
    decode_rich_message_times, decode_rich_recipient_candidates, extract_dotnet_timestamp, extract_utf16le_strings,
)
from hxdecode.folder import decode_rich_message_folder_reference
from hxdecode.mixed import decode_mixed_header, decode_mixed_message_times
from hxdecode.sync_folders import FolderObservation, ObservedRecipient, SyncFolderIndex


@dataclass(frozen=True, slots=True)
class BlobMailCandidate:
    blob: BlobDecode
    record_id: int
    message_id: str
    observation: FolderObservation


def decode_blob_header(blob):
    if blob.status != "decoded" or blob.payload is None or len(blob.payload) < 64:
        return None
    record_id = struct.unpack_from("<I", blob.payload, 20)[0]
    header = decode_mixed_header(record_id, blob.payload)
    return (record_id, header) if header and record_id else None


def meeting_message_class(strings) -> str | None:
    """Recognize an unambiguous meeting message class in a typed header."""
    classes = {
        value for value in strings
        if value in {"IPM.Schedule.Meeting.Request", "IPM.Schedule.Meeting.Canceled",
                     "IPM.Schedule.Meeting.Resp.Pos", "IPM.Schedule.Meeting.Resp.Neg",
                     "IPM.Schedule.Meeting.Resp.Tent"}
    }
    return next(iter(classes)) if len(classes) == 1 and "IPM.Note" not in strings else None


@dataclass(frozen=True, slots=True)
class MeetingSenderWitness:
    address: str
    name: str
    repeated_label: str


@dataclass(frozen=True, slots=True)
class LocalMeetingPreview:
    message_id: str
    sender_address: str
    preview: str
    sender_witness: MeetingSenderWitness | None = None


def decode_local_mixed_meeting_preview(record_id, payload):
    """Read the anchored sender and preview of the observed mixed meeting header."""
    header = decode_mixed_header(record_id, payload)
    if header is None or header.object_name != "message_header":
        return None
    strings = extract_utf16le_strings(payload)
    message_class = meeting_message_class(strings)
    ids = message_id_candidates(strings)
    if message_class is None or strings.count(message_class) != 1 or len(ids) != 1:
        return None
    position = strings.index(message_class)
    if position < 3 or position + 2 >= len(strings):
        return None
    sender, preview, message_id = strings[position - 3], strings[position + 1], strings[position + 2]
    addresses = {value for value in strings if re.fullmatch(r"[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+", value)}
    if message_id not in ids or addresses != {sender} or len(preview.strip()) < 40:
        return None
    name, label = strings[position - 2:position]
    witness = None
    if position >= 4 and strings[position - 4] == label and name.isprintable() and name != label:
        witness = MeetingSenderWitness(sender, name, label)
    return LocalMeetingPreview(message_id, sender, preview, witness)


@dataclass(frozen=True, slots=True)
class PrefixFiveMeetingBody:
    message_id: str
    message_class: str
    sent_at: datetime
    received_at: datetime
    display_at: datetime
    account_root_id: int
    folder_id: int
    html: str
    sender_witness: MeetingSenderWitness | None = None


def decode_prefix_five_meeting_body(payload, record_id, *, slot_format=None):
    """Decode the envelope and closed HTML of a referenced prefix-five meeting body."""
    if not record_id or not payload.startswith(b"\x05\0\0\0"):
        return None
    if decode_repeated_blob_record_id(payload) != record_id:
        if slot_format not in (0x05B0, 0x50FF1) or len(payload) < 111 or payload[10:15] != bytes(5):
            return None
        if any(struct.unpack_from("<I", payload, offset)[0] != record_id for offset in (39, 59, 67, 87, 107)):
            return None
    strings = extract_utf16le_strings(payload)
    ids = message_id_candidates(strings)
    message_class = meeting_message_class(strings)
    times = decode_rich_message_times(0x02B0, payload)
    display = extract_dotnet_timestamp(payload)
    folder = decode_rich_message_folder_reference(payload, 0x02B0)
    html = extract_unique_closed_html(payload)
    if (len(ids) != 1 or not message_class or not times or not times.sent_at
            or not times.received_at or not display or not folder or not html):
        return None
    witness = None
    position = strings.index(message_class)
    if position >= 1 and len(strings) > position + 17:
        sender, label, repeated_sender, name, repeated_label = strings[position + 13:position + 18]
        if (sender == repeated_sender == strings[position - 1] and label == repeated_label
                and name == strings[position + 11] and name.isprintable() and name != label):
            witness = MeetingSenderWitness(sender, name, label)
    if witness is None and message_class == "IPM.Schedule.Meeting.Request":
        witness = _alternate_meeting_sender(strings, position, payload=payload) or _meeting_sender_after_class(strings, position)
    return PrefixFiveMeetingBody(
        next(iter(ids)), message_class, times.sent_at, times.received_at, display, *folder[:2], html, witness,
    )


def _alternate_meeting_sender(strings, position, *, payload=None):
    if (position < 3 or len(strings) <= position + 16
            or strings[position:position + 5] != strings[position + 5:position + 10]):
        return None
    sender = strings[position - 1]
    name = strings[position + 11]
    label = strings[position - 2]
    if (not re.fullmatch(r"[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+", sender)
            or strings[position + 13] != sender or strings[position - 3] != strings[position + 10]
            or not name.isprintable() or name == label):
        return None
    matches = sum(
        strings[index - 2] == label and strings[index:index + 2] == [sender, name]
        for index in range(position + 16, len(strings) - 1)
    )
    if matches == 1:
        return MeetingSenderWitness(sender, name, label)
    if matches == 0 and payload is not None and strings.count(sender) == 3 and strings.count(name) == 2:
        tail = [sender, name]
        encoded_pair = ("\0" + "\0".join(tail) + "\0").encode("utf-16-le")
        pairs = sum(strings[index:index + 2] == tail for index in range(position + 16, len(strings) - 1))
        if pairs == 1 and payload.count(encoded_pair) == 1:
            return MeetingSenderWitness(sender, name, label)
    return None


def _meeting_sender_after_class(strings, position):
    if len(strings) <= position + 19 or strings[position:position + 5] != strings[position + 5:position + 10]:
        return None
    sender = strings[position + 12]
    name = strings[position + 11]
    label = strings[position + 14]
    if (not re.fullmatch(r"[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+", sender)
            or strings[position + 16] != sender or strings[position + 10] != strings[position + 13]
            or not name.isprintable() or name == label):
        return None
    matches = [
        index
        for index in range(position + 18, len(strings) - 1)
        if strings[index:index + 2] == [sender, label]
    ]
    if len(matches) != 1:
        return None
    index, = matches
    verified_name = name if name in (strings[index - 2], strings[index - 4]) else ""
    return MeetingSenderWitness(sender, verified_name, label)


def is_rich_meeting_slot(record_format, payload, strings):
    """Recognize the observed rich meeting layouts with a complete HTML body."""
    if record_format not in (0x04B0, 0x05B0, 0x507F1, 0x50FF1, 0x510F4) or meeting_message_class(strings) is None:
        return False
    html = extract_html_body(payload)
    return bool(html and has_closed_html(html))



def corroborate_blob_mail(blob, record_id, header, sync_folders):
    if header.object_name != "message_header":
        return None
    strings = extract_utf16le_strings(blob.payload)
    if "IPM.Note" not in strings and meeting_message_class(strings) is None:
        return None
    candidates = list(message_id_candidates(strings))
    display_time = extract_dotnet_timestamp(blob.payload)
    observation = sync_folders.resolve(candidates, display_time)
    if observation:
        return BlobMailCandidate(blob, record_id, candidates[0], observation)
    times = decode_mixed_message_times(record_id, blob.payload)
    if times:
        observation = sync_folders.resolve_with_message_times(
            candidates, times.sent_at, times.received_at, display_time,
        )
        if observation and observation.metadata.internet_message_id in candidates:
            return BlobMailCandidate(blob, record_id, observation.metadata.internet_message_id, observation)
    return None


def corroborate_mixed_header_rich_times(record_id, payload, candidates, sync_folders):
    """Accept the alternate timestamp layout of a typed header only with exact sync evidence."""
    header = decode_mixed_header(record_id, payload)
    if header is None or header.object_name != "message_header":
        return None
    display = extract_dotnet_timestamp(payload)
    times = decode_rich_message_times(0x0260, payload)
    if display is None or times is None:
        return None
    observation = sync_folders.resolve_with_message_times(
        candidates, times.sent_at, times.received_at, display,
    )
    return (observation, times) if observation is not None else None



def select_blob_mail(candidates, existing_record_ids, existing_message_ids, *, resolved_slot_mentions=frozenset()):
    """Yield one blob-only row per observed remote item, excluding conflicts."""
    grouped = {}
    conflicts = set()
    for candidate in candidates:
        observed = candidate.observation
        key = observed.account_id, observed.item_id
        if candidate.record_id in existing_record_ids or (
            candidate.message_id in existing_message_ids and candidate.blob.offset not in resolved_slot_mentions
        ):
            conflicts.add(key)
            continue
        digest = hashlib.sha256(candidate.blob.payload).digest()
        previous = grouped.get(key)
        if previous and previous[0] != digest:
            conflicts.add(key)
        elif previous is None or candidate.blob.offset < previous[1].blob.offset:
            grouped[key] = digest, candidate
    for key, (_, candidate) in grouped.items():
        if key not in conflicts:
            yield candidate

@dataclass(frozen=True, slots=True)
class BlobRecipientEvidence:
    source_offset: int
    account_id: str
    item_id: str
    recipients: tuple[ObservedRecipient, ...]
    expected_count: int
    identity_match_kind: str


def recover_rich_recipients(
    record_format: int, data: bytes, redactions: tuple[tuple[str, int], ...],
) -> tuple[ObservedRecipient, ...]:
    """Recover bounded address pairs and retain only independently known roles."""
    if not redactions:
        return ()
    role = redactions[0][0] if len(redactions) == 1 else "recipient"
    expected = sum(count for _, count in redactions)
    return tuple(
        ObservedRecipient(role, name, address)
        for address, name in decode_rich_recipient_candidates(
            record_format, data, expected, allow_partial=True,
        )
    )


def corroborate_blob_recipients(
    blob: BlobDecode, sync_folders: SyncFolderIndex,
) -> BlobRecipientEvidence | None:
    """Tie a rich blob's address pairs to one independently observed sync item."""
    if blob.status != "decoded" or not blob.payload:
        return None
    return corroborate_slot_recipients(blob.offset, 0x02B0, blob.payload, sync_folders)


def corroborate_slot_recipients(
    offset: int, record_format: int, data: bytes, sync_folders: SyncFolderIndex,
) -> BlobRecipientEvidence | None:
    """Tie complete rich mail bytes to a typed sync recipient observation."""
    if (record_format not in (0x0260, 0x02B0, 0x02B1, 0x209F0)
            or not data.startswith(b"\x02\0\0\0") or re.search(rb"<html", data, re.I) is None):
        return None
    timestamp = extract_dotnet_timestamp(data)
    candidates = sorted(message_id_candidates(extract_utf16le_strings(data)))
    observation = sync_folders.resolve(candidates, timestamp)
    match_kind = "display_time"
    if observation is None:
        times = decode_rich_message_times(record_format, data)
        if times is None:
            return None
        observation = sync_folders.resolve_with_message_times(
            candidates, times.sent_at, times.received_at, timestamp,
        )
        if observation is None:
            return None
        match_kind = "sent_received"
    _, redactions = sync_folders.recipient_redactions(observation)
    recipients = recover_rich_recipients(record_format, data, redactions)
    if not recipients:
        return None
    return BlobRecipientEvidence(
        offset, observation.account_id, observation.item_id, recipients,
        sum(count for _, count in redactions), match_kind,
    )
