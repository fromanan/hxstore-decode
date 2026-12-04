"""Corroborate a folder through an independently identified cached sibling."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class FiledMessage:
    source_offset: int
    account_id: str
    internet_message_id: str
    display_time: str
    account_root_id: int
    folder_id: int
    sender_address: str | None
    subject: str | None


class FolderSiblingIndex:
    """Index only directly filed records with confirmed message identities."""

    def __init__(self, messages):
        self._messages = {}
        for message in messages:
            key = (message.internet_message_id, message.display_time)
            self._messages.setdefault(key, []).append(message)

    def resolve(self, message_ids, display_time, sender, subject):
        if not display_time or not message_ids:
            return None
        matches = [
            record for message_id in set(message_ids)
            for record in self._messages.get((message_id, display_time), ())
        ]
        identities = {
            (record.account_id, record.internet_message_id, record.account_root_id, record.folder_id)
            for record in matches
        }
        if len(identities) != 1:
            return None
        compatible = [
            record for record in matches
            if len(message_ids) == 1
            or (sender and sender == record.sender_address)
            or (subject and subject == record.subject)
        ]
        return min(compatible, key=lambda record: record.source_offset) if compatible else None
