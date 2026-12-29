"""Decode the observed Outlook OMC category.cfg catalog format."""

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
import re


_HEADER = bytes.fromhex("03016a000001454945c2")
_ENTRY = bytes.fromhex("014703")
_LABEL = bytes.fromhex("00014603")
_NEXT = bytes.fromhex("01014945c2")
_END = bytes.fromhex("010101")
_LIMIT = 1024 * 1024


@dataclass(frozen=True, slots=True)
class OmcCategory:
    category_id: str
    name: str
    color_code: int


def decode_omc_categories(data: bytes) -> tuple[OmcCategory, ...]:
    """Decode a complete, recognized catalog, rejecting partial or unknown layouts."""
    if not data.startswith(_HEADER) or len(data) > _LIMIT:
        return ()
    offset = len(_HEADER)
    categories = []
    seen = set()
    while offset + 24 < len(data):
        color = data[offset]
        if data[offset + 1:offset + 4] != _ENTRY:
            return ()
        ident = data[offset + 4:offset + 20]
        if not ident.isdigit() or ident in seen or data[offset + 20:offset + 24] != _LABEL:
            return ()
        end = data.find(b"\x00", offset + 24)
        if end < 0:
            return ()
        try:
            name = data[offset + 24:end].decode("utf-8")
        except UnicodeError:
            return ()
        if not name or not name.isprintable() or name.strip() != name:
            return ()
        seen.add(ident)
        categories.append(OmcCategory(ident.decode("ascii"), name, color))
        tail = end + 1
        if data[tail:] == _END:
            return tuple(categories)
        if data[tail:tail + len(_NEXT)] != _NEXT:
            return ()
        offset = tail + len(_NEXT)
    return ()


def read_omc_category_catalogs(profile: Path):
    """Yield profile-relative source paths and definitions without following them outside the profile."""
    root = profile.resolve()
    for path in sorted((root / "Omc").glob("*/category.cfg")):
        try:
            resolved = path.resolve(strict=True)
            relative = resolved.relative_to(root)
            if resolved != path or not resolved.is_file():
                continue
            with resolved.open("rb") as source:
                payload = source.read(_LIMIT + 1)
        except (OSError, ValueError):
            continue
        for category in decode_omc_categories(payload):
            yield str(relative), category


def corroborate_hxstore_category_label(payload: bytes, category: OmcCategory) -> int | None:
    """Locate a unique label with both observed binary catalog ID witnesses."""
    if len(category.category_id) != 16 or not category.category_id.isascii() or not category.category_id.isdecimal():
        return None
    label = category.name.encode("utf-16-le")
    if not label:
        return None
    identifier = int(category.category_id, 16)
    left = identifier.to_bytes(8, "little")
    right = identifier.to_bytes(8, "big")
    matches = []
    start = payload.find(label)
    while start >= 0:
        first = start - len(label) - 57
        second = start - len(label) - 13
        if first >= 0 and payload[first:first + 8] == left and payload[second:second + 8] == right:
            matches.append(start)
            if len(matches) > 1:
                return None
        start = payload.find(label, start + 1)
    return matches[0] if matches else None


def iter_omc_category_id_pairs(payload: bytes, categories):
    """Yield candidate offsets containing both catalog ID words 44 bytes apart."""
    for ident in sorted({category.category_id for category in categories}):
        if len(ident) != 16 or not ident.isascii() or not ident.isdecimal():
            continue
        value = int(ident, 16)
        if not value:
            continue
        first = value.to_bytes(8, "little")
        second = value.to_bytes(8, "big")
        cursor = 0
        while (offset := payload.find(first, cursor)) >= 0:
            if payload[offset + 44:offset + 52] == second:
                yield ident, offset
            cursor = offset + 1


def audit_omc_category_tokens(payloads, categories):
    """Count isolated catalog words and full catalog pairs by payload scope."""
    categories = tuple(categories)
    words = {
        int(entry.category_id, 16).to_bytes(8, order)
        for entry in categories
        if len(entry.category_id) == 16 and entry.category_id.isascii()
        and entry.category_id.isdecimal() and int(entry.category_id, 16)
        for order in ("little", "big")
    }
    counts = Counter()
    record_ids = {}
    noncatalog_category_ids = {}
    for scope, record_id, payload in payloads:
        counts[scope, "payloads"] += 1
        if any(word in payload for word in words):
            counts[scope, "id_word"] += 1
            pairs = tuple(iter_omc_category_id_pairs(payload, categories))
            if pairs:
                counts[scope, "id_pair"] += 1
                counts[scope, "pair_observations"] += len(pairs)
                catalog_pairs = {
                    (entry.category_id, entry.entry_offset)
                    for entry in iter_hxstore_category_catalog_entries(payload)
                }
                if catalog_pairs:
                    counts[scope, "pair_payloads_with_catalog"] += 1
                    counts[scope, "pairs_in_catalog_entries"] += sum(pair in catalog_pairs for pair in pairs)
                if record_id:
                    record_ids.setdefault(scope, set()).add(record_id)
                else:
                    counts[scope, "pair_payloads_without_record_id"] += 1
                context = decode_prefix_one_category_context(payload, record_id)
                for pair in pairs:
                    category_id, offset = pair
                    has_mailbox_guid = decode_hxstore_category_pair_mailbox_guid(payload, offset) is not None
                    counts[scope, "pairs_with_mailbox_guid"] += has_mailbox_guid
                    if pair not in catalog_pairs:
                        counts[scope, "pairs_outside_catalog_entries"] += 1
                        if offset == 1252 and context == (category_id, category_id):
                            counts[scope, "noncatalog_pairs_in_repeated_id_context"] += 1
                        counts[scope, "noncatalog_pairs_with_mailbox_guid"] += has_mailbox_guid
                        noncatalog_category_ids.setdefault(scope, set()).add(category_id)
    for scope, ids in noncatalog_category_ids.items():
        counts[scope, "distinct_noncatalog_category_ids"] = len(ids)
    for scope, ids in record_ids.items():
        counts[scope, "distinct_pair_record_ids"] = len(ids)
    counts["all", "distinct_pair_record_ids"] = len(set().union(*record_ids.values()))
    return counts


@dataclass(frozen=True, slots=True)
class HxStoreCategoryCatalogEntry:
    category_id: str
    name: str
    entry_offset: int
    label_offset: int


_HXSTORE_CATALOG_PREFIX = b"\x06\x00\x00\x00"
_HXSTORE_LENGTH_MARKER = bytes.fromhex("8000000000")
_HXSTORE_ENTRY_TAIL = bytes.fromhex("00800000000008")


def iter_hxstore_category_catalog_entries(payload: bytes):
    """Decode length-framed catalog entries from the observed prefix-six layout."""
    if not payload.startswith(_HXSTORE_CATALOG_PREFIX):
        return
    cursor = 23
    while (marker := payload.find(_HXSTORE_LENGTH_MARKER, cursor)) >= 0:
        cursor = marker + 1
        entry = marker - 19
        name_size = int.from_bytes(payload[entry + 16:marker], "little") - 2
        if name_size < 2 or name_size % 2 or name_size > 4096:
            continue
        if (
            payload[entry + 12:entry + 16] != (name_size + 5).to_bytes(4, "little")
            or payload[entry + 24:entry + 26] != (name_size + 5).to_bytes(2, "little")
            or payload[entry + 26:entry + 33] != _HXSTORE_ENTRY_TAIL
        ):
            continue
        identifier = int.from_bytes(payload[entry:entry + 8], "little")
        category_id = f"{identifier:016x}"
        if not category_id.isdecimal() or payload[entry + 44:entry + 52] != identifier.to_bytes(8, "big"):
            continue
        label = entry + 57 + name_size
        end = label + name_size
        if payload[end:end + 2] != b"\0\0":
            continue
        try:
            name = payload[label:end].decode("utf-16-le")
        except UnicodeError:
            continue
        if name and name.isprintable() and name.strip() == name:
            yield HxStoreCategoryCatalogEntry(category_id, name, entry, label)

def decode_hxstore_category_catalog_reference(payload: bytes) -> int | None:
    """Read an agreeing header ID from a structurally verified category catalog."""
    if len(payload) < 63 or payload[39:43] != payload[59:63]:
        return None
    identity = int.from_bytes(payload[39:43], "little")
    if identity and next(iter_hxstore_category_catalog_entries(payload), None) is not None:
        return identity
    return None


_HXSTORE_MAILBOX_PAIR_FIELDS = bytes.fromhex(
    "03000303007e000000000080080040000000000300000000000000000000000000000000"
)
_MAILBOX_GUID = re.compile(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)


def decode_hxstore_category_pair_mailbox_guid(payload: bytes, pair_offset: int) -> str | None:
    """Read a GUID beside a catalog ID pair in the observed mailbox layout."""
    if pair_offset < 0 or pair_offset + 92 > len(payload):
        return None
    start = pair_offset
    first = payload[start:start + 8]
    if (
        not any(first)
        or payload[start + 8:start + 44] != _HXSTORE_MAILBOX_PAIR_FIELDS
        or first[::-1] != payload[start + 44:start + 52]
        or payload[start + 52:start + 56] != b"\x00\x03\x24\x00"
    ):
        return None
    guid = payload[start + 56:start + 92]
    return guid.decode("ascii").lower() if _MAILBOX_GUID.fullmatch(guid) else None


def decode_prefix_one_category_context(payload: bytes, record_id: int | None):
    """Read the two words in the repeated-ID context at decoded offset 1252."""
    if not record_id or len(payload) < 1304 or payload[:4] != b"\x01\0\0\0":
        return None
    encoded = record_id.to_bytes(4, "little")
    if any(payload[at:at + 4] != encoded for at in (39, 59, 67, 1227, 1243, 1284)):
        return None
    leading = int.from_bytes(payload[1252:1260], "little")
    following = int.from_bytes(payload[1296:1304], "big")
    return f"{leading:016x}", f"{following:016x}"


def iter_repeated_category_pair_regions(payload, category_pairs):
    """Yield repeated mailbox category regions in the observed 1,393-byte layout."""
    category_pairs = set(category_pairs)
    for category_id, first in sorted(category_pairs, key=lambda pair: (pair[1], pair[0])):
        second = first + 1393
        start = first - 1196
        end = second + 196
        if start < 0 or end > len(payload):
            continue
        mailbox = decode_hxstore_category_pair_mailbox_guid(payload, first)
        if mailbox is None or (category_id, second) not in category_pairs:
            continue
        if payload[start:first + 196] == payload[start + 1393:end]:
            yield category_id, mailbox, first, second, start, 1392
