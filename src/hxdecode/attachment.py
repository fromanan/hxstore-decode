"""Enumerate attachment references and local availability without opening files."""

from dataclasses import dataclass
from pathlib import Path
from stat import S_ISREG
import struct
from typing import Iterator

from hxdecode.decompress import decode_store_record
from hxdecode.extract import extract_email_fields, extract_utf16le_strings
from hxdecode.files import resolve_profile_file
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


def iter_attachment_references(store: HxStoreFile) -> Iterator[AttachmentReference]:
    """Yield explicit file references with source-record provenance."""
    profile = store.path.parent
    for record in store.iter_data_records():
        if len(record.raw_data) < 12:
            continue
        kind = struct.unpack_from("<I", record.raw_data, 8)[0]
        record_id, data, _ = decode_store_record(store, record)
        strings = extract_utf16le_strings(data)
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
            yield AttachmentReference(
                record_id, record.slot_header.file_offset,
                strings[index - 1] if index > 0 else path.name,
                path, size, sender, "IPM.Note" in strings,
            )
