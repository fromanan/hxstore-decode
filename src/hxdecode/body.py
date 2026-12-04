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
from pathlib import Path
from typing import Iterator

from hxdecode.constants import MSG_DATA_ID_OFFSETS
from hxdecode.decompress import decode_store_record
from hxdecode.extract import extract_utf16le_strings
from hxdecode.files import resolve_profile_file
from hxdecode.parser import HxStoreFile


@dataclass
class EmailBody:
    """Extracted email body content."""

    record_id: int
    html: str
    text: str
    source: str  # "inline", "messagedata", "sibling", "efmdata", or "preview"


# Formats that carry inline HTML bodies
_HTML_FORMATS = {0x03B0, 0x03B1, 0x310F4, 0x30FF1}
_HTML_START = re.compile(rb"<html(?=[\s>])", re.IGNORECASE)
_HTML_END = re.compile(rb"</html\s*>", re.IGNORECASE)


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
            return remaining[0]

    return ""


class BodyIndex:
    """Index for efficient email body lookup.

    Builds an in-memory index mapping message-IDs to records
    with HTML bodies, enabling cross-record body resolution.
    """

    def __init__(self, store: HxStoreFile) -> None:
        self._store = store
        # message_id -> (record_id, decompressed_bytes)
        self._html_by_msgid: dict[str, tuple[int, bytes]] = {}
        # record_id -> decompressed_bytes (for records with inline HTML)
        self._html_by_rid: dict[int, bytes] = {}
        # record_id -> (format_type, decompressed_bytes, utf16_strings)
        self._all_records: dict[int, tuple[int, bytes, list[str]]] = {}
        # record_id -> list of EFMData file paths
        self._efm_by_rid: dict[int, list[Path]] = {}
        # message_id -> list of record_ids (for fast sibling lookup)
        self._rids_by_msgid: dict[str, list[int]] = {}
        self._built = False

    def build(self) -> None:
        """Scan all records and build the body index."""
        if self._built:
            return

        profile_dir = self._store.path.parent

        for rec in self._store.iter_data_records():
            if len(rec.raw_data) < 12:
                continue
            raw_ft = struct.unpack_from("<I", rec.raw_data, 8)[0]
            rid, decompressed, _ = decode_store_record(self._store, rec)
            utf16 = extract_utf16le_strings(decompressed)
            self._all_records[rid] = (raw_ft, decompressed, utf16)

            # Index all message-IDs for fast sibling lookup
            for s in utf16:
                if s.startswith("<") and "@" in s and s.endswith(">"):
                    if s not in self._rids_by_msgid:
                        self._rids_by_msgid[s] = []
                    if rid not in self._rids_by_msgid[s]:
                        self._rids_by_msgid[s].append(rid)

            is_mail = "IPM.Note" in utf16
            if (is_mail or raw_ft in _HTML_FORMATS) and _HTML_START.search(decompressed):
                self._html_by_rid[rid] = decompressed
                for s in utf16:
                    if s.startswith("<") and "@" in s and s.endswith(">"):
                        self._html_by_msgid[s] = (rid, decompressed)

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

        Tries in order:
        1. Inline HTML body in this record
        2. HTML body from a sibling record (same message-ID)
        3. EFMData gzip file on disk (referenced by record or sibling)
        4. Body preview text from UTF-16LE strings
        """
        self.build()

        if record_id not in self._all_records:
            return None

        raw_ft, decompressed, utf16 = self._all_records[record_id]

        # 1. Inline HTML
        if record_id in self._html_by_rid:
            html = extract_html_body(decompressed)
            if html:
                return EmailBody(
                    record_id=record_id,
                    html=html,
                    text=html_to_text(html),
                    source="inline",
                )

        # 2a. _messageDataId link (0x10013 -> 0x03B0)
        for offset in MSG_DATA_ID_OFFSETS:
            if offset + 4 > len(decompressed):
                continue
            data_id = struct.unpack_from("<I", decompressed, offset)[0]
            if data_id != record_id and data_id in self._html_by_rid:
                html = extract_html_body(self._html_by_rid[data_id])
                if html:
                    return EmailBody(
                        record_id=data_id,
                        html=html,
                        text=html_to_text(html),
                        source="messagedata",
                    )

        # 2b. Sibling via message-ID (check inline HTML and EFMData)
        sibling_rid = None
        for s in utf16:
            if s.startswith("<") and "@" in s and s.endswith(">"):
                if s in self._html_by_msgid:
                    sibling_rid, sibling_data = self._html_by_msgid[s]
                    html = extract_html_body(sibling_data)
                    if html:
                        return EmailBody(
                            record_id=sibling_rid,
                            html=html,
                            text=html_to_text(html),
                            source="sibling",
                        )

        # 3. EFMData gzip files (on this record or sibling)
        efm_rids = [record_id]
        if sibling_rid and sibling_rid != record_id:
            efm_rids.append(sibling_rid)
        # Also check all records with same message-ID (using pre-built index)
        for s in utf16:
            if s.startswith("<") and "@" in s and s.endswith(">"):
                for rid2 in self._rids_by_msgid.get(s, ()):
                    if rid2 not in efm_rids:
                        efm_rids.append(rid2)

        for rid in efm_rids:
            for path in self._efm_by_rid.get(rid, ()):
                html = self._read_efm_body(path)
                if html:
                    return EmailBody(
                        record_id=rid,
                        html=html,
                        text=html_to_text(html),
                        source="efmdata",
                    )

        # 4. Body preview
        preview = extract_body_preview(utf16, raw_ft)
        if preview:
            return EmailBody(
                record_id=record_id,
                html="",
                text=preview,
                source="preview",
            )

        return None

    @staticmethod
    def _read_efm_body(path: Path) -> str | None:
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

    def iter_bodies(self) -> Iterator[tuple[int, EmailBody]]:
        """Yield (record_id, EmailBody) for all email records."""
        self.build()
        for rid in self._all_records:
            raw_ft, decompressed, utf16 = self._all_records[rid]
            if "IPM.Note" not in utf16:
                continue
            body = self.get_body(rid)
            if body:
                yield rid, body
