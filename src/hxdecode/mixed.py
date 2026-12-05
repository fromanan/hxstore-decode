"""Decode structurally verified 0x10013 mixed-record headers."""

from dataclasses import dataclass
import re
import struct

from hxdecode.extract import MessageTimes as MixedMessageTimes, decode_datetime_ticks


_GUID_TEXT = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


MIXED_FORMAT = 0x10013
OBJECT_NAMES = {
    0x004D: "folder",
    0x0068: "calendar_item",
    0x00BF: "message_header",
    0x00E0: "contact",
    0x0120: "search_session",
}


@dataclass(frozen=True, slots=True)
class MixedHeader:
    object_type: int
    account_root_id: int
    entry_count: int
    declared_size: int

    @property
    def object_name(self):
        if self.object_type == 0x016A and self.entry_count == 1 and self.declared_size == 134:
            return "attachment_reference"
        return OBJECT_NAMES.get(self.object_type)


def decode_mixed_header(record_id, data):
    """Validate the layout signature and embedded ID before exposing fields."""
    if len(data) < 64 or data[:8] != bytes(8):
        return None
    count, size, version, tag, local_id = struct.unpack_from("<IIHHI", data, 8)
    if version != 6 or tag != 0x0570 or local_id != record_id or not 1 <= count <= 10:
        return None
    return MixedHeader(
        struct.unpack_from("<H", data, 44)[0],
        struct.unpack_from("<I", data, 48)[0],
        count,
        size,
    )


def decode_mixed_chain_header(record_id: int, data: bytes, *, source_kind: str) -> MixedHeader | None:
    """Validate the envelope size and entry count for the observed mixed ID chain."""
    header = decode_mixed_header(record_id, data)
    adjustment = {"record_slot": 8, "blob": 16}.get(source_kind)
    if header is None or adjustment is None:
        return None
    counts = {
        0x0049: 1, 0x00AA: 1, 0x00C9: 1, 0x00E8: 1, 0x0120: 1, 0x016A: 1, 0x01AE: 1,
        0x0172: 8, 0x01AD: 1, 0x01B0: 2, 0x0219: 1, 0x0288: 1, 0x8008: 1,
        0x02A4: 2, 0x02A5: 5, 0x02A8: 2, 0x02A9: 1, 0x02BD: 3, 0x033C: 1,
    }
    if header.entry_count != counts.get(header.object_type) or len(data) != header.declared_size + adjustment:
        return None
    observed_size = {0x016A: 134, 0x01AD: 148, 0x0288: 134, 0x8008: 340}.get(header.object_type)
    if observed_size is not None and header.declared_size != observed_size:
        return None
    if header.object_type == 0x016A:
        member = struct.pack("<I", record_id)
        if (not header.account_root_id or record_id in (0, header.account_root_id)
                or any(data[offset:offset + 4] != member for offset in (36, 87))):
            return None
    return header


def decode_016a_attachment_reference(record_id: int, data: bytes, *, source_kind: str):
    """Return the root, opaque word and common core of a validated reference copy."""
    header = decode_mixed_chain_header(record_id, data, source_kind=source_kind)
    if header is None or header.object_type != 0x016A:
        return None
    core_end = header.declared_size + 8
    if any(data[core_end:]):
        return None
    return header.account_root_id, struct.unpack_from("<I", data, 132)[0], data[:core_end]


def decode_0049_alternate_reference(record_id: int, data: bytes, *, source_kind: str):
    """Return the root and alternate ID from a complete typed 0x0049 record."""
    header = decode_mixed_chain_header(record_id, data, source_kind=source_kind)
    if header is None or header.object_type != 0x0049 or not header.account_root_id:
        return None
    alternate, = struct.unpack_from("<I", data, 36)
    if alternate in (0, record_id, header.account_root_id):
        return None
    return header.account_root_id, alternate


def decode_00aa_folder_reference(record_id: int, data: bytes, *, source_kind: str):
    """Read the repeated local folder ID in the long 0x00aa blob layout."""
    if source_kind != "blob":
        return None
    header = decode_mixed_chain_header(record_id, data, source_kind=source_kind)
    if (header is None or header.object_type != 0x00AA or header.declared_size != 1208
            or not header.account_root_id):
        return None
    folder, = struct.unpack_from("<I", data, 378)
    if folder in (0, record_id, header.account_root_id) or data[378:382] != data[398:402]:
        return None
    return header.account_root_id, folder


def decode_0219_address(record_id: int, data: bytes, *, source_kind: str) -> str | None:
    """Read the bounded address field without interpreting its recipient role."""
    header = decode_mixed_chain_header(record_id, data, source_kind=source_kind)
    if source_kind != "blob" or header is None or header.object_type != 0x0219 or header.declared_size != 778:
        return None
    # The fixed field starts at 380 and terminates before the next text field.
    for end in range(382, 425, 2):
        if data[end:end + 2] != bytes(2):
            continue
        try:
            address = data[380:end].decode("utf-16-le")
        except UnicodeDecodeError:
            return None
        return address if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", address) else None
    return None


def decode_01ad_prefix_eight_reference(record_id: int, data: bytes, *, source_kind: str) -> int | None:
    """Read the unaligned root ID repeated in a complete 0x01ad header."""
    header = decode_mixed_chain_header(record_id, data, source_kind=source_kind)
    if header is None or header.object_type != 0x01AD or data[46:50] != data[54:58]:
        return None
    root, = struct.unpack_from("<I", data, 46)
    return root if root not in (0, record_id) else None


def decode_prefix_one_member_reference(record_id: int, data: bytes, *, source_kind: str) -> int | None:
    """Read a parent candidate from a supported typed prefix-one member layout."""
    header = decode_mixed_chain_header(record_id, data, source_kind=source_kind)
    if header is None:
        return None
    if header.object_type == 0x00E8 and header.declared_size == 230:
        parent, = struct.unpack_from("<I", data, 36)
    elif header.object_type == 0x01AE:
        parent = header.account_root_id
    else:
        return None
    return parent if parent not in (0, record_id) else None


def decode_calendar_0172_reference(record_id: int, data: bytes) -> tuple[int, int] | None:
    """Read the repeated 0x0172 candidate from the observed long calendar slot."""
    header = decode_mixed_header(record_id, data)
    if (header is None or header.object_type != 0x0068 or header.declared_size != 1194
            or len(data) != header.declared_size + 8 or not header.account_root_id):
        return None
    target, = struct.unpack_from("<I", data, 56)
    if target in (0, record_id, header.account_root_id) or data[56:60] != data[653:657]:
        return None
    return header.account_root_id, target


def decode_mixed_chain_repeated_id(record_id: int, data: bytes, *, source_kind: str) -> int | None:
    """Return the repeated ID in the observed 0x02A8 envelope."""
    header = decode_mixed_chain_header(record_id, data, source_kind=source_kind)
    if header is None or header.object_type != 0x02A8 or len(data) < 288:
        return None
    identifiers = {struct.unpack_from("<I", data, offset)[0] for offset in (144, 164, 256, 284)}
    if len(identifiers) != 1 or identifiers.intersection({0, record_id, header.account_root_id}):
        return None
    return identifiers.pop()


def iter_mixed_chain_repeated_ids(
    record_id: int, data: bytes, candidate_ids, *, source_kind: str, target_object_type: int | None = None,
):
    """Find the first complete repeated field group for each known candidate ID."""
    header = decode_mixed_chain_header(record_id, data, source_kind=source_kind)
    if header is None:
        return
    distances = {
        0x02A8: (20, 112, 140),
        0x02A5: (20, 112, 140, 160, 188, 208, 236),
    }.get(header.object_type)
    if target_object_type is not None:
        if (header.object_type, target_object_type) != (0x02A5, 0x0288):
            return
        distances = (20, 112, 140)
    if distances is None or len(data) < 64 + distances[-1] + 4:
        return
    for candidate in sorted(set(candidate_ids) - {0, record_id, header.account_root_id}):
        encoded = struct.pack("<I", candidate)
        start = 64
        while (offset := data.find(encoded, start, len(data) - distances[-1])) >= 0:
            if all(data[offset + delta:offset + delta + 4] == encoded for delta in distances):
                yield candidate, offset
                break
            start = offset + 1


def iter_811f3_container_members(record_format: int, data: bytes, candidate_ids, *, object_type: int):
    """Find complete ID groups for independently typed members of an 0x811f3 slot."""
    if record_format != 0x811F3 or len(data) != 224_142:
        return
    if object_type == 0x0120:
        yield from iter_search_session_rows(data, candidate_ids)
        return

    distances = {
        0x0172: (20, 160, 188, 208, 236),
        0x01B0: (20, 160, 188, 296, 324),
        0x033C: (20, 120, 148),
    }.get(object_type)
    if distances is None:
        return
    yield from _iter_container_id_groups(data, candidate_ids, distances)


def iter_mixed_root_members(record_format: int, data: bytes, candidate_ids, *, object_type: int):
    """Find the observed ID group for a typed member of a mixed root."""
    distances = {
        (0x02B0, 0x0219): (20, 120, 148),
        (0x06B0, 0x00AA): (20, 112, 140),
        (0x607F1, 0x00AA): (20, 112, 140),
        (0x607F1, 0x0049): (28,),
    }.get((record_format, object_type))
    if distances is not None:
        yield from _iter_container_id_groups(data, candidate_ids, distances)


def _iter_container_id_groups(data, candidate_ids, distances):
    for candidate in sorted(set(candidate_ids) - {0}):
        encoded = struct.pack("<I", candidate)
        start = 64
        while (offset := data.find(encoded, start, len(data) - distances[-1])) >= 0:
            if all(data[offset + delta:offset + delta + 4] == encoded for delta in distances):
                yield candidate, offset
                break
            start = offset + 1


def iter_search_session_rows(data: bytes, candidate_ids):
    """Read known session IDs in adjacent 18-byte rows of a verified root."""
    positions = {}
    for candidate in set(candidate_ids) - {0}:
        marker = struct.pack("<II", candidate, 0)
        for match in re.finditer(re.escape(marker), data):
            if 64 <= match.start() <= len(data) - 18:
                positions[match.start()] = candidate
    seen = set()
    for offset, candidate in sorted(positions.items()):
        if candidate not in seen and (offset - 18 in positions or offset + 18 in positions):
            seen.add(candidate)
            yield candidate, offset


def iter_033c_container_members(record_format: int, data: bytes, candidate_ids):
    """Find complete ID groups for independently typed 0x033c members."""
    return iter_811f3_container_members(record_format, data, candidate_ids, object_type=0x033C)


def iter_811f3_repeated_mail_items(record_format: int, data: bytes, known_item_ids):
    """Find corroborated immutable IDs in the two aligned mail item lists."""
    if record_format != 0x811F3 or len(data) != 224_142:
        return
    stride = 116
    separation = 1206
    size = 51
    # Discover candidate rows by exact ID and require a neighboring pair
    # to corroborate the layout. Unknown bytes remain uninterpreted.
    matches = {}
    for token in known_item_ids:
        if len(token) != size:
            continue
        for occurrence in re.finditer(re.escape(token), data):
            position = occurrence.start()
            if data[position + separation:position + separation + size] == token:
                matches[position] = token
    for position, token in sorted(matches.items()):
        if position - stride in matches or position + stride in matches:
            yield token, position, position + separation


_SECTION_MARKER = bytes.fromhex("00010000000001")
_SECTION_HEADER = struct.Struct("<IHHIHH")


@dataclass(frozen=True, slots=True)
class MixedSectionHeader:
    offset: int
    declared_length: int
    subtype: int
    object_type: int

    def payload(self, data: bytes) -> bytes:
        start = self.offset + _SECTION_HEADER.size
        return data[start:start + self.declared_length]


def iter_mixed_section_headers(record_id: int, data: bytes, *, include_incomplete=False):
    """Yield bounded section headers with an exact marker and repeated length."""
    if decode_mixed_header(record_id, data) is None:
        return
    position = 64
    while (marker := data.find(_SECTION_MARKER, position)) >= 0:
        position = marker + 1
        offset = marker + len(_SECTION_MARKER)
        if offset + _SECTION_HEADER.size > len(data):
            break
        length, version, subtype, repeated, padding, object_type = _SECTION_HEADER.unpack_from(data, offset)
        if (
            version == 5 and padding == 0 and subtype and object_type
            and length == repeated and length > 0
            and (include_incomplete or offset + _SECTION_HEADER.size + length <= len(data))
        ):
            yield MixedSectionHeader(offset, length, subtype, object_type)


def decode_mixed_message_times(record_id: int, data: bytes, *, allow_prefix=False) -> MixedMessageTimes | None:
    """Decode sent and received timestamps for the corroborated message-header layout."""
    header = decode_mixed_header(record_id, data)
    if header is None or header.object_name != "message_header":
        return None
    for section in iter_mixed_section_headers(record_id, data, include_incomplete=allow_prefix):
        if (section.offset, section.subtype, section.object_type) != (270, 0x060F, 0x00C9):
            continue
        if min(len(data), section.offset + _SECTION_HEADER.size + section.declared_length) < 1010:
            return None
        return MixedMessageTimes(decode_datetime_ticks(struct.unpack_from("<Q", data, 1002)[0]),
                                 decode_datetime_ticks(struct.unpack_from("<Q", data, 562)[0]))
    return None


@dataclass(frozen=True, slots=True)
class MixedFolderReference:
    section_offset: int
    folder_record_id: int
    first_payload_offset: int
    repeated_payload_offset: int
    section_guid: str | None = None
    section_guid_payload_offset: int | None = None


def iter_unclassified_folder_references(record_id, data):
    """Yield repeated folder-ID witnesses in the observed 0x00C9 layout."""
    header = decode_mixed_header(record_id, data)
    if header is None or header.object_type != 0x00C9:
        return
    for section in iter_mixed_section_headers(record_id, data):
        if (section.subtype, section.object_type) != (0x01B2, 0x01B1):
            continue
        payload = section.payload(data)
        guids = []
        for offset in (422, 510, 512):
            if payload[offset - 2:offset] != b"\0\0" or payload[offset + 72:offset + 74] != b"\0\0":
                continue
            try:
                value = payload[offset:offset + 72].decode("utf-16-le")
            except UnicodeDecodeError:
                continue
            if _GUID_TEXT.fullmatch(value):
                guids.append((value.lower(), offset))
        guid, guid_offset = guids[0] if len(guids) == 1 else (None, None)
        for first, repeat in ((224, 244), (328, 348)):
            if len(payload) < repeat + 4:
                continue
            folder_id = struct.unpack_from("<I", payload, first)[0]
            repeated = struct.unpack_from("<I", payload, repeat)[0]
            if folder_id and folder_id == repeated and folder_id != record_id:
                yield MixedFolderReference(section.offset, folder_id, first, repeat, guid, guid_offset)


REPEATED_METADATA_ID_FORMATS = frozenset({0x0150, 0x0160, 0x0190, 0x0191, 0x01B0})


def has_small_metadata_slot_identity(record_id: int, payload: bytes) -> bool:
    """Recognize repeated self-ID fields in the observed metadata layouts."""
    if not 0 < record_id <= 0xffffffff or len(payload) < 71 or payload[:4] != b"\x01\0\0\0":
        return False
    return all(struct.unpack_from("<I", payload, offset)[0] == record_id for offset in (39, 59, 67))


def decode_small_metadata_reference(record_id: int, payload: bytes) -> int | None:
    """Read an observed repeated non-self identifier from an observed metadata slot layout."""
    if len(payload) < 119 or not has_small_metadata_slot_identity(record_id, payload):
        return None
    candidate = struct.unpack_from("<I", payload, 87)[0]
    if candidate in (0, record_id):
        return None
    return candidate if all(
        struct.unpack_from("<I", payload, offset)[0] == candidate for offset in (107, 115)
    ) else None



def decode_folder_guid_tail(payload: bytes) -> tuple[str, ...]:
    """Read the three distinct GUIDs at observed offsets from the payload end."""
    offsets = (18811, 9985, 4345)
    if len(payload) < offsets[0]:
        return ()
    guids = []
    for distance in offsets:
        start = len(payload) - distance
        try:
            guid = payload[start:start + 72].decode("utf-16-le")
        except UnicodeDecodeError:
            return ()
        if not _GUID_TEXT.fullmatch(guid):
            return ()
        guids.append(guid.lower())
    return tuple(guids) if len(set(guids)) == len(offsets) else ()
