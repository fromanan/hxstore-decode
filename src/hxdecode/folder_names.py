"""Recover local folder labels next to exact Outlook immutable folder IDs."""

from collections import defaultdict
from dataclasses import dataclass
import re


_VIEW_NAME_TAG = re.compile(rb"(?:.\x0e){4}.\x01\x01\x01\x01\x00", re.DOTALL)
_ID_SIZE = 89


@dataclass(frozen=True, slots=True)
class FolderNameCoverage:
    account_id: str
    folder_id: str
    exact_id_payloads: int
    tagged_name_payloads: int
    distinct_tagged_names: int


class FolderNameIndex:
    def __init__(self, folder_catalog):
        identities = defaultdict(set)
        for folder in folder_catalog:
            try:
                raw = bytes.fromhex(folder.folder_id)
            except ValueError:
                continue
            if len(raw) == _ID_SIZE:
                identities[raw].add((folder.account_id, folder.folder_id))
        self._raw_ids = {
            raw: next(iter(keys)) for raw, keys in identities.items() if len(keys) == 1
        }
        self._scan = re.compile(b"|".join(map(re.escape, identities))) if identities else None
        self._names = defaultdict(lambda: defaultdict(set))
        self._locations = defaultdict(set)

    def add(self, data: bytes, source_offset: int):
        if self._scan is None:
            return
        matches = list(self._scan.finditer(data))
        for index, match in enumerate(matches):
            key = self._raw_ids.get(match.group())
            if key is None:
                continue
            self._locations[key].add(source_offset)
            next_id = matches[index + 1].start() if index + 1 < len(matches) else len(data)
            name = self.label_after_id(data, match.start(), limit=next_id)
            if name:
                self._names[key][name].add(source_offset)

    @classmethod
    def label_after_id(cls, data, id_offset, *, limit=None):
        """Decode the bounded label field following an immutable folder ID."""
        if limit is None:
            limit = len(data)
        marker = _VIEW_NAME_TAG.search(data, id_offset + _ID_SIZE, min(id_offset + 165, limit))
        return cls._read_name(data, marker.end(), limit) if marker else None

    @staticmethod
    def _read_name(data, start, limit):
        for end in range(start, min(start + 320, limit - 1), 2):
            if data[end:end + 2] != b"\0\0":
                continue
            try:
                label = data[start:end].decode("utf-16-le")
            except UnicodeDecodeError:
                return None
            if label and label.strip() == label and label.isprintable():
                return label
            return None
        return None

    def coverage(self):
        """Count distinct physical sources with exact IDs and recognized name fields."""
        for account, folder in sorted(self._raw_ids.values()):
            key = account, folder
            labels = self._names.get(key, {})
            labeled_locations = {offset for locations in labels.values() for offset in locations}
            yield FolderNameCoverage(
                account, folder, len(self._locations.get(key, ())), len(labeled_locations), len(labels),
            )

    def resolve(self, account_id, folder_id):
        labels = self._names.get((account_id, folder_id), {})
        if len(labels) != 1:
            return None
        label, locations = next(iter(labels.items()))
        return (label, len(locations)) if len(locations) >= 2 else None
