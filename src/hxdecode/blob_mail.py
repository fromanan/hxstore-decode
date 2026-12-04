"""Identify independently corroborated mail headers carried in HxStore blobs."""

from dataclasses import dataclass
import hashlib
import struct

from hxdecode.blob import BlobDecode
from hxdecode.body import message_id_candidates
from hxdecode.extract import extract_dotnet_timestamp, extract_utf16le_strings
from hxdecode.mixed import decode_mixed_header, decode_mixed_message_times
from hxdecode.sync_folders import FolderObservation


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


def select_blob_mail(candidates, existing_record_ids, existing_message_ids):
    """Yield one blob-only row per observed remote item, excluding conflicts."""
    grouped = {}
    conflicts = set()
    for candidate in candidates:
        observed = candidate.observation
        key = observed.account_id, observed.item_id
        if candidate.record_id in existing_record_ids or candidate.message_id in existing_message_ids:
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
