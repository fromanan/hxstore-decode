"""Resolve dated folder observations from local Outlook sync responses."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
import gzip
from pathlib import Path
import re
import xml.etree.ElementTree as ET


MAX_RESPONSE_BYTES = 8_000_000
HEADER_OPERATIONS = frozenset((
    "GetMessage", "GetMessageHeaderById", "GetMessageHeaderInFolder",
    "GetNotification", "BeginSync",
))
HEADER_TAGS = frozenset(("MessageHeader", "NewMessageHeader", "UpdatedMessageHeader", "Conversation"))
RESPONSE_NAME = re.compile(r"\.([A-Za-z]+)\.\d+\.res\.xmlgz\Z")


def tag(node):
    return node.tag.rsplit("}", 1)[-1]


def fields(node):
    return {tag(child): (child.text or "").strip() for child in node}


def read_response(path):
    try:
        with gzip.open(path, "rb") as response:
            payload = response.read(MAX_RESPONSE_BYTES + 1)
        if len(payload) > MAX_RESPONSE_BYTES or b"<!DOCTYPE" in payload.upper():
            return None
        root = ET.fromstring(payload)
    except (OSError, EOFError, ET.ParseError):
        return None
    return root if tag(root) == "response" else None


def utc_time(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc) if parsed.tzinfo is not None else None


@dataclass(frozen=True)
class ObservedRecipient:
    kind: str
    name: str
    address: str


@dataclass(frozen=True)
class MessageMetadata:
    sent_at: datetime | None
    received_at: datetime | None
    has_attachment: bool | None
    pinned: bool | None
    importance: str | None


def boolean(value):
    return {"0": False, "1": True}.get(value)


@dataclass(frozen=True)
class FolderObservation:
    account_id: str
    item_id: str
    folder_id: str
    folder_name: str
    display_time: datetime
    observed_at: str
    metadata: MessageMetadata


class SyncFolderIndex:
    """Corroborate a single HxStore Message-ID candidate with a display timestamp."""

    def __init__(self, profile: Path):
        self._by_message_id = defaultdict(dict)
        self._folder_names = {}
        self._recipients = {}
        log_root = profile / "Osa"
        files = []
        for path in log_root.rglob("*.res.xmlgz"):
            match = RESPONSE_NAME.search(path.name)
            if match and match[1] in HEADER_OPERATIONS | {"GetFolder"}:
                files.append((match[1], path))
        for operation, path in files:
            if operation == "GetFolder":
                self._scan_folders(path)
        for operation, path in files:
            if operation in HEADER_OPERATIONS:
                self._scan_headers(path)

    def _scan_folders(self, path):
        root = read_response(path)
        if root is None:
            return
        context = fields(root)
        account, stamp = context.get("AccountId"), context.get("LogTime")
        if not account or not stamp:
            return
        for view in root.iter():
            if tag(view) != "View":
                continue
            info = fields(view)
            key = (account, info.get("ImmId"))
            label = info.get("DisplayName")
            if key[1] and label:
                previous = self._folder_names.get(key)
                if previous is None or stamp > previous[0]:
                    self._folder_names[key] = (stamp, label)
                elif stamp == previous[0] and previous[1] != label:
                    self._folder_names[key] = (stamp, None)

    def _scan_headers(self, path):
        root = read_response(path)
        if root is None:
            return
        context = fields(root)
        account, stamp = context.get("AccountId"), context.get("LogTime")
        if not account or not stamp:
            return
        for flattened in root.iter():
            if tag(flattened) != "FlattenedMessage":
                continue
            children = {tag(child): child for child in flattened}
            header = children.get("MessageHeader")
            data = children.get("MessageData")
            if header is None or data is None:
                continue
            item = fields(header).get("ImmId")
            if not item or item != fields(data).get("ImmId"):
                continue
            # Absence of recipient elements can mean the response omitted them.
            recipients = []
            for node in data:
                kind = tag(node).lower()
                if kind not in ("to", "cc", "bcc"):
                    continue
                person = fields(node)
                address = person.get("EmailAddress", "")
                if address:
                    recipients.append(ObservedRecipient(kind, person.get("DisplayName", ""), address))
            if not recipients:
                continue
            key = (account, item)
            previous = self._recipients.get(key)
            values = tuple(dict.fromkeys(recipients))
            if previous is None or stamp > previous[0]:
                self._recipients[key] = (stamp, values)
            elif stamp == previous[0] and values != previous[1]:
                self._recipients[key] = (stamp, ())

        for header in root.iter():
            if tag(header) not in HEADER_TAGS:
                continue
            info = fields(header)
            item = info.get("ImmId")
            mid = info.get("InternetMessageId")
            view = next((node for node in header if tag(node) == "ViewId"), None)
            folder_id = fields(view).get("ImmId") if view is not None else None
            if not item or not mid or not folder_id:
                continue
            name = self._folder_names.get((account, folder_id), (None, None))[1]
            timestamp = utc_time(info.get("DisplayTime", ""))
            observation = (
                FolderObservation(
                    account, item, folder_id, name, timestamp, stamp,
                    MessageMetadata(
                        utc_time(info.get("SentTime", "")),
                        utc_time(info.get("ReceivedOrRenewTime", "")),
                        boolean(info.get("HasAttachment")),
                        boolean(info.get("IsPinned")),
                        info.get("Importance") or None,
                    ),
                )
                if name and timestamp else None
            )
            key = (account, item)
            previous = self._by_message_id[mid].get(key)
            if previous is None or stamp > previous[0]:
                self._by_message_id[mid][key] = (stamp, observation)
            elif stamp == previous[0] and previous[1] != observation:
                self._by_message_id[mid][key] = (stamp, None)

    def resolve(self, message_ids, timestamp):
        if timestamp is None or len(message_ids) != 1:
            return None
        items = self._by_message_id.get(message_ids[0], {})
        if len(items) != 1:
            return None
        _, observation = next(iter(items.values()))
        if observation and observation.display_time == timestamp:
            return observation
        return None


    def recipients(self, observation):
        """Return the last explicit recipient observation for a corroborated item."""
        return self._recipients.get((observation.account_id, observation.item_id), (None, ()))
