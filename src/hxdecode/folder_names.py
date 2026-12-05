"""Recover local folder labels next to exact Outlook immutable folder IDs."""

from collections import defaultdict
import re


_VIEW_NAME_TAG = re.compile(rb"(?:.\x0e){4}.\x01\x01\x01\x01\x00", re.DOTALL)
_ID_SIZE = 89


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
        self._scan = re.compile(b"|".join(map(re.escape, self._raw_ids))) if self._raw_ids else None
        self._names = defaultdict(lambda: defaultdict(set))

    def add(self, data: bytes, source_offset: int):
        if self._scan is None:
            return
        for match in self._scan.finditer(data):
            name = self.label_after_id(data, match.start())
            if name:
                self._names[self._raw_ids[match.group()]][name].add(source_offset)

    @classmethod
    def label_after_id(cls, data, id_offset):
        """Decode the bounded label field following an immutable folder ID."""
        marker = _VIEW_NAME_TAG.search(data, id_offset + _ID_SIZE, id_offset + 165)
        return cls._read_name(data, marker.end()) if marker else None

    @staticmethod
    def _read_name(data, start):
        for end in range(start, min(start + 320, len(data) - 1), 2):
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

    def resolve(self, account_id, folder_id):
        labels = self._names.get((account_id, folder_id), {})
        if len(labels) != 1:
            return None
        label, locations = next(iter(labels.items()))
        return (label, len(locations)) if len(locations) >= 2 else None
