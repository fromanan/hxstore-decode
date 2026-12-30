"""Enumerate attachment references and local availability without opening files."""

from collections import defaultdict
from dataclasses import dataclass
import os
import re
from pathlib import Path
from stat import S_ISREG
import struct
from typing import Iterable, Iterator

from hxdecode.blob import BlobDecode
from hxdecode.blob_mail import decode_blob_header
from hxdecode.decompress import decode_store_record
from hxdecode.extract import extract_email_fields, extract_utf16le_strings
from hxdecode.files import resolve_profile_file
from hxdecode.mixed import MIXED_FORMAT, decode_mixed_header, iter_mixed_section_headers
from hxdecode.parser import HxStoreFile


@dataclass(frozen=True, slots=True)
class AttachmentReference:
    record_id: int
    record_offset: int
    filename: str
    disk_path: Path
    size: int | None
    sender_email: str
    in_mail_record: bool
    cache_reference: str = ""
    is_message_header: bool = False
    section_offset: int | None = None
    section_filename: str | None = None
    section_size: int | None = None
    section_media_type: str | None = None
    section_attachment_id: str | None = None


def attachment_reference_evidence(reference: AttachmentReference, source_kind: str, resolved_profile: Path) -> dict:
    """Serialize attachment evidence for archive consumers."""
    return {
        "kind": "attachment_reference", "source_offset": reference.record_offset,
        "source_kind": source_kind, "cache_reference": reference.cache_reference,
        "is_message_header": reference.is_message_header,
        "record_id": reference.record_id, "filename_candidate": reference.filename,
        "relative_path": reference.disk_path.relative_to(resolved_profile).as_posix(),
        "local_size_bytes": reference.size, "in_mail_record": reference.in_mail_record,
        "section_offset": reference.section_offset, "section_filename": reference.section_filename,
        "section_size_bytes": reference.section_size, "section_media_type": reference.section_media_type,
        "section_attachment_id": reference.section_attachment_id,
    }


@dataclass(frozen=True, slots=True)
class AttachmentMessageLink:
    """A non-mail source corroborated by a direct reference in one message header."""

    source: AttachmentReference
    message: AttachmentReference
    method: str = "unique_message_header_path"


@dataclass(frozen=True, slots=True)
class LocalAttachmentFile:
    relative_path: str
    size: int
    modified_at: float | None = None
    created_at: float | None = None
    inode: int | None = None
    modified_ns: int | None = None
    changed_ns: int | None = None


def iter_local_attachment_files(profile: Path) -> Iterator[LocalAttachmentFile]:
    """Enumerate regular files below profile attachment directories without opening them."""
    files = profile.resolve() / "Files"
    if files.is_symlink():
        return
    for directory, subdirs, filenames in os.walk(files, followlinks=False):
        path = Path(directory)
        relative = path.relative_to(files)
        if len(relative.parts) == 2:
            subdirs[:] = [name for name in subdirs if name == "Attachments"]
        if len(relative.parts) < 3:
            continue
        for name in filenames:
            file = path / name
            try:
                info = file.lstat()
            except OSError:
                continue
            if S_ISREG(info.st_mode):
                yield LocalAttachmentFile(
                    str(file.relative_to(files.parent)), info.st_size,
                    info.st_mtime, getattr(info, "st_birthtime", None),
                    info.st_ino, info.st_mtime_ns, info.st_ctime_ns,
                )



def decode_attachment_section_id(payload: bytes) -> str | None:
    """Read the repeated 72-byte ID from a typed attachment section."""
    identifier = payload[786:858]
    if len(identifier) == 72 and any(identifier) and identifier == payload[1010:1082]:
        return identifier.hex()
    return None

def iter_attachment_references(store: HxStoreFile) -> Iterator[AttachmentReference]:
    """Yield explicit file references with source-record provenance."""
    profile = store.path.parent
    for record in store.iter_data_records():
        if len(record.raw_data) < 12:
            continue
        kind = struct.unpack_from("<I", record.raw_data, 8)[0]
        record_id, data, _ = decode_store_record(store, record)
        strings = extract_utf16le_strings(data)
        is_mail = "IPM.Note" in strings
        mixed = decode_mixed_header(record_id, data) if kind == MIXED_FORMAT and is_mail else None
        is_message_header = mixed is not None and mixed.object_name == "message_header"
        yield from _references(
            profile, record_id, record.slot_header.file_offset, kind, strings, is_mail, is_message_header, data,
        )


def iter_blob_attachment_references(profile: Path, blob: BlobDecode) -> Iterator[AttachmentReference]:
    """Inventory explicit blob paths, with ownership only for validated mail headers."""
    payload = blob.payload
    if blob.status != "decoded" or payload is None or "/Attachments/".encode("utf-16-le") not in payload:
        return
    decoded = decode_blob_header(blob)
    strings = extract_utf16le_strings(payload)
    is_header = bool(decoded and decoded[1].object_name == "message_header" and "IPM.Note" in strings)
    record_id = decoded[0] if decoded else 0
    yield from _references(profile, record_id, blob.offset, MIXED_FORMAT, strings, is_header, is_header, payload)


def _references(profile, record_id, record_offset, kind, strings, is_mail, is_message_header, data):
    section_references = defaultdict(dict)
    section_sizes = {}
    section_types = {}
    section_ids = {}
    if is_message_header and "/Attachments/".encode("utf-16-le") in data:
        for section in iter_mixed_section_headers(record_id, data):
            if (section.subtype, section.object_type) == (0x031E, 0x016A):
                payload = section.payload(data)
                section_ids[section.offset] = decode_attachment_section_id(payload)
                section_strings = extract_utf16le_strings(payload)
                if section_strings and re.fullmatch(
                    r"(?:application|audio|font|image|message|model|text|video)/[a-z0-9!#$&^_.+-]+",
                    section_strings[0], re.IGNORECASE,
                ):
                    section_types[section.offset] = section_strings[0].lower()
                # Confirmed against physical files in this typed layout.
                if len(payload) >= 564:
                    candidate = struct.unpack_from("<Q", payload, 556)[0]
                    if candidate <= 0x7FFF_FFFF_FFFF_FFFF:
                        section_sizes[section.offset] = candidate
                for index, value in enumerate(section_strings):
                    if "/Attachments/" not in value:
                        continue
                    name = section_strings[index - 1] if index else ""
                    suffix = Path(value).suffix.casefold()
                    if not suffix or Path(name).suffix.casefold() != suffix or "/" in name or "\\" in name:
                        name = None
                    section_references[value].setdefault(section.offset, set()).add(name)
    paths = set()
    for index, value in enumerate(strings):
        if "/Attachments/" not in value:
            continue
        path = resolve_profile_file(profile, value, "Attachments")
        if path is None or path in paths:
            continue
        paths.add(path)
        try:
            info = path.stat()
            size = info.st_size if S_ISREG(info.st_mode) else None
        except OSError:
            size = None
        sender, _, _ = extract_email_fields(strings, kind)
        evidence = section_references[value]
        offset, names = next(iter(evidence.items())) if len(evidence) == 1 else (None, set())
        section_name = next(iter(names)) if len(names) == 1 else None
        yield AttachmentReference(
            record_id, record_offset,
            strings[index - 1] if index > 0 else path.name,
            path, size, sender, is_mail, value, is_message_header,
            offset, section_name, section_sizes.get(offset), section_types.get(offset), section_ids.get(offset),
        )

def iter_attachment_message_links(
    store: HxStoreFile, *, references: Iterable[AttachmentReference] | None = None,
) -> Iterator[AttachmentMessageLink]:
    """Link non-mail references only when one validated message header cites the same path.

    The link corroborates a path already present in a message header. It does
    not infer ownership from file names, file IDs, or other paths in a batch.
    """
    messages: dict[str, dict[int, AttachmentReference]] = defaultdict(dict)
    sources = []
    for reference in iter_attachment_references(store) if references is None else references:
        if reference.is_message_header:
            messages[reference.cache_reference][reference.record_offset] = reference
        elif not reference.in_mail_record:
            sources.append(reference)

    for source in sources:
        matches = messages.get(source.cache_reference)
        if matches is not None and len(matches) == 1:
            yield AttachmentMessageLink(source, next(iter(matches.values())))


_INLINE_ATTACHMENT_PREFIX = bytes.fromhex("00000e320e510e020e250e21")
_INLINE_ATTACHMENT_SUFFIX = bytes.fromhex("07330e7e0e700e250101010100")
_INLINE_ATTACHMENT_SEPARATORS = (_INLINE_ATTACHMENT_PREFIX + _INLINE_ATTACHMENT_SUFFIX,) + tuple(
    _INLINE_ATTACHMENT_PREFIX + bytes.fromhex("0d030d030d") + bytes([code]) + _INLINE_ATTACHMENT_SUFFIX
    for code in (0x1A, 0x1C, 0x1E, 0x20, 0x2A)
) + (
    bytes.fromhex(
        "00000e7c0e9f0e990e480e7c0e7c0e360e910e320e250e700e020e990e9f0e8a0e21"
        "074407330e7e0e700e2501010101fff8821200"
    ),
    bytes.fromhex(
        "00000e0a0e910e250e320e0a0e7c0e700e250e210e700e210e8a0e320e0a0e020e990e990e020e0a0e2c"
        "0e510e210e700e9907330e7e0e700e2501010101fffc8212fff8821200"
    ),
    bytes.fromhex(
        "00000e0a0e910e250e320e0a0e7c0e700e1a0e7c0e0a0e9f0e510e210e700e990e020e990e990e020e0a0e2c"
        "0e510e210e700e9907330e7e0e700e2501010101fffc8212fff8821200"
    ),
)


_INLINE_ATTACHMENT_LONG_SUFFIX = bytes.fromhex("01010101fff78212fff38212ffef8212ffeb821200")


def _matches_inline_attachment_sequence(payload, start, end):
    if any(start + separator + end in payload for separator in _INLINE_ATTACHMENT_SEPARATORS):
        return True
    for match in re.finditer(re.escape(start), payload):
        cursor = match.end()
        for length in (87, 95):
            gap = payload[cursor:cursor + length]
            if (
                gap.startswith(bytes(2)) and gap[26:28] == b"\x0d\x20"
                and gap.endswith(_INLINE_ATTACHMENT_LONG_SUFFIX)
                and (length == 87 or gap[66:74] == _INLINE_ATTACHMENT_SUFFIX[:8])
                and payload.startswith(end, cursor + length)
            ):
                return True
    return False


# These layouts vary across messages. Use them only when the cache already
# knows the attachment belongs to the message independently of this sequence.
_EXACT_VARIABLE_INLINE_SEPARATORS = (
    bytes.fromhex(
        "00000e020e990e990e020e0a0e2c0e210e1a0e320e510e020e250e210101010100"
    ),
    bytes.fromhex(
        "00000e7c0e9f0e990e480e7c0e7c0e360d1a0e480e480d1c0ea20e700e020e1a07330e7e0e700e"
        "2501010101fff8821200"
    ),
    bytes.fromhex(
        "00000e320e510e250e090e020d240d280d1a0d220d280d260d260d1e0e090e210d200d240d200e"
        "0a0d2a0e1a0d200e1a0d260d1c0d030d030e090e0a0d1a0d1a0e230e090e210d1c01010101fffc"
        "8212fff48212fff08212ffec8212ffe8821200"
    ),
)
_REVERSED_INLINE_SEPARATORS = (
    bytes.fromhex(
        "00000e0a0e910e250e320e0a0e7c0e700e990e020e910e360e320e990e210e510e0a0e2c0e210e"
        "0a0e360e210e1a07330e7e0e700e2501010101fffc8212fff8821200"
    ),
    bytes.fromhex(
        "00000e0a0e910e250e320e0a0e7c0e700e250e210e700e210e8a0e320e0a0e020e990e990e020e"
        "0a0e2c0e510e210e700e9907330e7e0e700e2501010101fffc8212fff8821200"
    ),
    bytes.fromhex(
        "00000d280e020e090d2a0d200e210d1c0e0a0d260d220e230d280d200d1e0e0a0d240d2a0d200e"
        "230e1a0d030e1a0d2a0e090e210d1e0d220d240d1e0d1a0e0a0e0a07330e7e0e700e2501010101"
        "fff78212fff38212ffef8212ffeb821200"
    ),
)
_VARIABLE_INLINE_PREFIXES = tuple(
    separator[:8] for separator in (*_EXACT_VARIABLE_INLINE_SEPARATORS, *_REVERSED_INLINE_SEPARATORS)
)
_VARIABLE_INLINE_SEPARATORS = tuple(map(re.escape, _EXACT_VARIABLE_INLINE_SEPARATORS)) + (
    re.escape(bytes.fromhex(
        "00000e0a0e910e250e320e0a0e7c0e700e990e020e910e360e320e990e210e510e0a0e2c0e21"
        "0e0a0e360e210e1a07330e7e0e700e2501010101fffc8212fff8821200"
    )),
    re.escape(bytes.fromhex(
        "00000e0a0e910e250e320e0a0e7c0e700e990e020e910e360e320e990e210e510e9f0e700e0a"
        "0e2c0e210e0a0e360e210e1a07330e7e0e700e2501010101fffc8212fff8821200"
    )),
    rb"\x00\x00.{6}\x0d.{17}\x0d\x20.{4}\x0d.\x0e\x09.{4}\x0d.{3}\x0d.{3}"
    rb"\x0d.{7}\x0d.{5}\x0d.{3}\x07\x33\x0e\x35\x0e\x7e\x0e\x25"
    + re.escape(_INLINE_ATTACHMENT_LONG_SUFFIX),
    rb"\x00\x00\x0e\x7c\x0e\x9f\x0e\x99\x0e\x48\x0e\x7c\x0e\x7c\x0e\x36"
    rb"..(?:\x0e.){5}.{4}\x01{4}\xff\xf8\x82\x12\x00",
    rb"\x00\x00(?:\x0e.){5}\x0e\x7c(?:\x0e.){2}\x0e\xa6"
    rb"..\x0e.\x0e.\x0e...\x0e...\x0e.{9}\xff\xf8\x82\x12\x00",
    rb"\x00\x00\x0e\x32\x0e\x51\x0e.\x0e.\x0e...(?:\x0d.){3}\x0d...\x0d...\x0e..."
    rb"\x0d\x20..\x0d\x20..\x0d...\x0d...\x0d\x26\x0d\x1c.."
    rb"\x0d...\x0d...\x0d...\x0e...\x0e.{9}(?:\xff.\x82\x12){4}\x00",
    re.escape(bytes.fromhex(
        "00000e320e510e020e250e210d030d030d1e07330e350e7e0e250101010100"
    )),
    re.escape(bytes.fromhex(
        "00000e320e510e020e250e210e090d2a0d030d240d1c0e0a0d240e020e1a0d260d200e230d20"
        "0d220d260d1e0d280d200d260d1c0e020d2a0d200d200d2a0e090e0a0d280e230e0a0d240e09"
        "01010101fff28212ffee8212ffea8212ffe6821200"
    )),
)


_INLINE_MEDIA_HEADER = bytes.fromhex("00000000000000010000000001")
_INLINE_MEDIA_DESCRIPTOR = bytes.fromhex(
    "1d840311aa6611cd9bc800aa002fc45a0d00aa19290c0290784eb626be2172e1afc70002"
)
_INLINE_MEDIA_TYPES = frozenset(("image/png", "image/jpeg", "image/gif", "image/webp"))


def _matches_inline_media_sequence(payload, token, media_type, filename, path):
    start = token.encode("utf-16-le")
    media = media_type.encode("utf-16-le")
    end = (filename + "\0" + path).encode("utf-16-le")
    for match in re.finditer(re.escape(start + _INLINE_MEDIA_HEADER), payload):
        media_offset = match.start() + len(start) + 919
        if not payload.startswith(media, media_offset):
            continue
        descriptor_offset = media_offset + len(media)
        if (payload.startswith(bytes.fromhex("0000000068010000"), descriptor_offset)
                and payload.startswith(_INLINE_MEDIA_DESCRIPTOR, descriptor_offset + 31)
                and payload.startswith(end, descriptor_offset + 94)):
            return True
    return False


def _matches_repeated_inline_content_id(payload, filename, path, image_name, content_id):
    suffix = Path(image_name).suffix
    if not re.fullmatch(re.escape(content_id) + r"\[[0-9a-fA-F]{5}\]" + re.escape(suffix), Path(path).name):
        return False
    start = (filename + "\0" + path).encode("utf-16-le")
    end = (image_name + "\0" + content_id + "\0").encode("utf-16-le")
    for match in re.finditer(re.escape(start), payload):
        cursor = match.end()
        for length, ending in ((49, b"\xff\xf8\x82\x12\0"), (71, b"\xff\xf8\x82\x12\0"),
                               (95, b"\xff\xeb\x82\x12\0")):
            gap = payload[cursor:cursor + length]
            if gap.startswith(bytes(2)) and gap.endswith(ending) and payload.startswith(end, cursor + length):
                return True
    return False


def iter_inline_attachment_references(payload: bytes, content_ids, *, variable_only=False):
    """Yield CID, filename and path triples from recognized binary sequences.

    Variable layouts require independently established ownership before use.
    """
    if not content_ids or (
        _INLINE_ATTACHMENT_PREFIX not in payload
        and _INLINE_ATTACHMENT_LONG_SUFFIX not in payload
        and (b"\x82\x12\x00" if variable_only else b"\xff\xf8\x82\x12\x00") not in payload
        and not (variable_only and (
            _INLINE_MEDIA_DESCRIPTOR in payload or any(prefix in payload for prefix in _VARIABLE_INLINE_PREFIXES)
        ))
    ):
        return
    strings = extract_utf16le_strings(payload)
    matched = set()
    fallback = []
    if variable_only:
        for filename, path, image_name in zip(strings, strings[1:], strings[2:]):
            content_id, _, extension = image_name.rpartition(".")
            if (content_id not in content_ids or extension.casefold() not in ("png", "jpg", "gif")
                    or not path.startswith("~/Files/") or "/Attachments/" not in path):
                continue
            start = (filename + "\0" + path).encode("utf-16-le")
            end = image_name.encode("utf-16-le")
            if any(start + separator + end in payload for separator in _REVERSED_INLINE_SEPARATORS):
                matched.add(content_id)
                yield content_id, filename, path
            elif _matches_repeated_inline_content_id(payload, filename, path, image_name, content_id):
                fallback.append((content_id, filename, path))

        for token, media_type, filename, path in zip(strings, strings[1:], strings[2:], strings[3:]):
            content_id = token.removeprefix("<").removesuffix(">")
            if (content_id in content_ids and media_type in _INLINE_MEDIA_TYPES
                    and path.startswith("~/Files/") and "/Attachments/" in path
                    and _matches_inline_media_sequence(payload, token, media_type, filename, path)):
                matched.add(content_id)
                yield content_id, filename, path

    for token, filename, path in zip(strings, strings[1:], strings[2:]):
        content_id = token.removeprefix("<").removesuffix(">")
        if content_id not in content_ids or not path.startswith("~/Files/") or "/Attachments/" not in path:
            continue
        start = token.encode("utf-16-le")
        end = (filename + "\0" + path).encode("utf-16-le")
        if variable_only:
            if any(re.search(re.escape(start) + gap + re.escape(end), payload, re.DOTALL)
                   for gap in _VARIABLE_INLINE_SEPARATORS):
                matched.add(content_id)
                yield content_id, filename, path
            elif _matches_inline_attachment_sequence(payload, start, end):
                matched.add(content_id)
        elif _matches_inline_attachment_sequence(payload, start, end):
            yield content_id, filename, path
    yield from (entry for entry in fallback if entry[0] not in matched)


def decode_prefix_one_inline_owner(payload: bytes, record_id: int, relative_path: str) -> int | None:
    """Find a bounded, repeated local mail ID before an inline attachment path."""
    from hxdecode.blob import decode_prefix_one_record_id

    container = decode_prefix_one_record_id(payload)
    if not container or not record_id or container == record_id:
        return None
    owner = struct.pack("<I", record_id)
    path = ("~/" + relative_path + "\0").encode("utf-16-le")
    matches = set()
    for match in re.finditer(re.escape(path), payload):
        for distance in (674, 676):
            at = match.start() - distance
            if at >= 71 and all(payload.startswith(owner, at + d) for d in (0, 20, 28, 48, 68, 554)):
                matches.add(at)
    return next(iter(matches)) if len(matches) == 1 else None


def corroborate_016a_attachment_path(payload: bytes, relative_path: str, root_id: int, member_id: int):
    """Require two matching attachment path groups with repeated root and member IDs."""
    if not payload.startswith(b"\x02\0\0\0") or not root_id or member_id in (0, root_id):
        return ()
    path = ("~/" + relative_path + "\0").encode("utf-16-le")
    root, member = struct.pack("<I", root_id), struct.pack("<I", member_id)
    groups = []
    for match in re.finditer(re.escape(path), payload):
        for distance in (1111, 1113):
            at = match.start() - distance
            if (at >= 0 and all(payload.startswith(member, at + d) for d in (0, 20, 160, 188))
                    and all(payload.startswith(root, at + d) for d in (12, 28, 48, 76, 112, 132))):
                groups.append((at, match.start(), distance))
    if len(groups) == 2 and groups[0][2] == groups[1][2]:
        return tuple((at, path_at) for at, path_at, _ in groups)
    return ()


def corroborate_rich_body_attachment_id(payload: bytes, relative_path: str, identifier: bytes) -> str | None:
    """Recognize repeated attachment IDs surrounding a rich-body path."""
    if len(identifier) != 72 or not any(identifier):
        return None
    path = ("~/" + relative_path).encode("utf-16-le")
    for match in re.finditer(re.escape(path), payload):
        start, end = match.span()
        tail = payload[end:end + 4]
        if tail in (b"\x00\x00R\x00", b"\x00\x00T\x00"):
            is_t_variant = tail[2] == ord("T")
            minimum_lead = 635 if is_t_variant else 619
            alignment_base = 155 if is_t_variant else 147
            for first in re.compile(re.escape(bytes(4) + identifier)).finditer(
                payload, max(0, start - 769), start - minimum_lead + 72,
            ):
                lead = start - first.start() - 4
                if not minimum_lead <= lead <= 765 or (lead + alignment_base) % 2:
                    continue
                if not payload.startswith(identifier, start - lead + 224):
                    continue
                following = (lead + alignment_base) // 2
                alignment = following % 2
                for offset in range(following - alignment, following + alignment + 1, 2):
                    if payload.startswith(identifier, start + offset):
                        return "repeated_descriptor"
        if tail in (b"\x00\x00K\x00", b"\x00\x00C\x00") and start >= 471:
            following = 390 if tail[2] == ord("K") else 738
            if (payload.startswith(bytes(4) + identifier, start - 471)
                    and payload.startswith(identifier, start - 353)):
                if payload.startswith(identifier, start + following):
                    return "compact_descriptor"
                extended = 2040 if tail[2] == ord("K") else 2576
                if payload.startswith(struct.pack("<I", 72) + identifier, start + extended - 4):
                    return "extended_compact_descriptor"
        if _matches_length_prefixed_attachment_id(payload, start, end, tail, identifier):
            return "length_prefixed_descriptor"
    return None


def _matches_length_prefixed_attachment_id(payload, start, end, tail, identifier):
    if len(tail) != 4 or tail[:2] != bytes(2) or tail[2] not in b"ACKMNOSW" or tail[3]:
        return False
    repeated = bytes(4) + identifier
    length_prefixed = struct.pack("<I", len(identifier)) + identifier
    if payload.find(length_prefixed, max(end + 4, start + 276), start + 926) < 0:
        return False
    pattern = re.compile(re.escape(repeated))
    return any(
        payload.startswith(repeated, first.start() + gap)
        for first in pattern.finditer(payload, max(0, start - 504), start - 248)
        for gap in (112, 114)
    )


def corroborate_short_attachment_id(payload: bytes, relative_path: str, identifier: bytes) -> bool:
    """Check the two descriptor copies beside an independently owned path."""
    if len(identifier) != 72 or not any(identifier):
        return False
    path = ("~/" + relative_path).encode("utf-16-le")
    for match in re.finditer(re.escape(path), payload):
        start, end = match.span()
        marker = payload[end:end + 4]
        for lead, second, markers in (
            (333, 221, (b"\0\0R\0", b"\0\0T\0", b"\0\0K\0")),
            (335, 221, (b"\0\0R\0", b"\0\0T\0", b"\0\0K\0")),
            (449, 337, (b"\0\0C\0",)),
        ):
            if (start >= lead + 4 and marker in markers
                    and payload.startswith(bytes(4) + identifier, start - lead - 4)
                    and payload.startswith(identifier, start - second)):
                return True
    return False


def corroborate_rich_slot_attachment_media_type(
    payload: bytes, relative_path: str, identifier: bytes, download_size: int,
) -> str | None:
    """Return the media type from a corroborated rich attachment descriptor."""
    result = corroborate_rich_slot_attachment_descriptor(payload, relative_path, identifier, download_size)
    return result[0] if result else None


def decode_adjacent_attachment_filename(payload: bytes, relative_path: str) -> str | None:
    """Read a unique filename directly before a verified attachment path."""
    suffix = Path(relative_path).suffix.casefold()
    if not suffix:
        return None
    path = ("~/" + relative_path + "\0").encode("utf-16-le")
    names = set()
    for match in re.finditer(re.escape(path), payload):
        end = match.start()
        prefix = payload[max(0, end - 520):end]
        fields = extract_utf16le_strings(prefix)
        if not fields:
            continue
        name = fields[-1]
        if (len(name) <= 255 and "/" not in name and chr(92) not in name
                and name.casefold() != Path(relative_path).name.casefold()
                and Path(name).suffix.casefold() == suffix
                and prefix.endswith((name + "\0").encode("utf-16-le"))):
            names.add(name)
    return next(iter(names)) if len(names) == 1 else None


def corroborate_rich_slot_attachment_descriptor(
    payload: bytes, relative_path: str, identifier: bytes, download_size: int,
) -> tuple[str, str | None] | None:
    """Read media type and filename from a rich descriptor with verified identity."""
    if (payload[:4] not in (bytes(4), b"\x02\0\0\0") or len(identifier) != 72
            or not any(identifier) or not 0 < download_size < 2**63):
        return None
    path_prefix = "~/Files/".encode("utf-16le")
    path = ("~/" + relative_path + "\0").encode("utf-16le")
    matches = []
    for match in re.finditer(re.escape(identifier), payload):
        start, media_start = match.span()
        if start < 230 or struct.unpack_from("<Q", payload, start - 230)[0] != download_size:
            continue
        # The media string is followed by its terminator and a 20-byte field.
        for media_end in range(media_start, min(media_start + 256, len(payload) - 1), 2):
            if payload[media_end:media_end + 2] == bytes(2):
                break
        else:
            continue
        try:
            media_type = payload[media_start:media_end].decode("utf-16le")
        except UnicodeDecodeError:
            continue
        if not re.fullmatch(r"(?:application|audio|font|image|message|model|text|video)/[a-z0-9!#$&^_.+-]+",
                            media_type, re.IGNORECASE):
            continue
        second = media_end + 22
        if not payload.startswith(identifier, second):
            continue
        path_start = payload.find(path_prefix, second + 72, second + 72 + 1024)
        if path_start >= 0 and payload.startswith(path, path_start):
            matches.append((media_type.lower(), path_start))
    if len(matches) != 1:
        return None
    media_type, path_start = matches[0]
    local_suffix = Path(relative_path).suffix.casefold()
    fields = extract_utf16le_strings(payload[:path_start])
    if not fields or not local_suffix:
        return media_type, None
    filename = fields[-1]
    if ("/" in filename or chr(92) in filename
            or Path(filename).suffix.casefold() != local_suffix
            or not payload[:path_start].endswith((filename + "\0").encode("utf-16le"))):
        return media_type, None
    return media_type, filename
