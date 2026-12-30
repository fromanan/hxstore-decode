"""Resolve dated folder observations from local Outlook sync responses."""

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
from pathlib import Path
import re
from uuid import UUID
import xml.etree.ElementTree as ET


MAX_RESPONSE_BYTES = 8_000_000
HEADER_OPERATIONS = frozenset((
    "GetMessage", "GetMessageHeaderById", "GetMessageHeaderInFolder",
    "GetNotification", "BeginSync",
))
WELL_KNOWN_FOLDERS = {
    "Inbox (1)": "Inbox",
    "Drafts (2)": "Drafts",
    "SentItems (3)": "Sent Items",
    "DeletedItems (4)": "Deleted Items",
    "JunkMail (5)": "Junk Email",
    "ConversationHistory (11)": "Conversation History",
}
HEADER_TAGS = frozenset(("MessageHeader", "NewMessageHeader", "UpdatedMessageHeader", "Conversation"))
RESPONSE_NAME = re.compile(r"\.([A-Za-z]+)\.\d+\.res\.xmlgz\Z")


def tag(node):
    return node.tag.rsplit("}", 1)[-1]


def fields(node):
    return {tag(child): (child.text or "").strip() for child in node}


def is_diagnostic_token(value):
    return value.lstrip().lower().startswith("pii:")


def visible_value(value):
    return value if value and not is_diagnostic_token(value) else None


def network_id(value):
    if value:
        try:
            return str(UUID(value))
        except ValueError:
            pass
    return None


def read_response(path, *, document_type="response"):
    try:
        with gzip.open(path, "rb") as response:
            payload = response.read(MAX_RESPONSE_BYTES + 1)
        if len(payload) > MAX_RESPONSE_BYTES or b"<!DOCTYPE" in payload.upper():
            return None
        root = ET.fromstring(payload)
    except (OSError, EOFError, ET.ParseError):
        return None
    return root if tag(root) == document_type else None


def sync_mailbox_guid_owners(profile: Path) -> dict[str, set[str]]:
    """Read all observed mailbox GUID owners from successful initialization."""
    accounts = defaultdict(set)
    for path in (profile / "Osa").rglob("*.Initialize.*.res.xmlgz"):
        root = read_response(path)
        if root is None:
            continue
        context = fields(root)
        account = visible_value(context.get("AccountId"))
        if not account or context.get("StatusCode") != "Success":
            continue
        responses = [node for node in root if tag(node) == "Initialize"]
        if len(responses) != 1:
            continue
        values = [node.text or "" for node in responses[0] if tag(node) == "MailboxGuid"]
        guid = network_id(values[0].strip()) if len(values) == 1 else None
        if guid:
            accounts[guid].add(account)
    return dict(accounts)


def iter_sync_mailbox_guids(profile: Path):
    """Read unambiguous mailbox GUID to account links from successful initialization."""
    for guid, owners in sorted(sync_mailbox_guid_owners(profile).items()):
        if len(owners) == 1:
            yield guid, next(iter(owners))


def utc_time(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc) if parsed.tzinfo is not None else None


def sync_timestamp(value):
    """Decode the ISO or .NET tick representations used by sync responses."""
    if len(value) == 18 and value.isascii() and value.isdecimal():
        parsed = datetime(1, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(value) // 10)
    else:
        parsed = utc_time(value)
    return parsed if parsed and 1990 <= parsed.year <= 2100 else None


def _body_value_state(nodes):
    if len(nodes) != 1:
        return "ambiguous" if nodes else "absent"
    values = [(node.text or "").strip() for node in nodes[0] if tag(node) == "Value"]
    if len(values) > 1:
        return "ambiguous"
    if not values or not values[0]:
        return "metadata_only"
    return "redacted" if is_diagnostic_token(values[0]) else "visible"


@dataclass(frozen=True)
class MessageDataObservation:
    received_at: datetime | None
    is_read: bool | None
    is_partial: bool | None
    is_truncated: bool | None
    observed_at: str
    network_message_id: str | None = None
    in_reply_to_id: str | None = None
    reply_to_recipients: tuple["ObservedRecipient", ...] = ()
    redacted_reply_to_count: int = 0
    _redacted_reply_to_tokens: tuple[str, ...] = field(default=(), repr=False)
    full_body_hash_key: str | None = None
    full_body_is_truncated: bool | None = None
    owner_reaction_type_is_redacted: bool | None = None
    _owner_reaction_type: str | None = field(default=None, repr=False)
    full_body_value_state: str | None = None
    full_body_fragment_bounds: tuple[tuple[int, int], ...] = ()


@dataclass(frozen=True)
class MessageProperties:
    account_id: str
    item_id: str
    observed_at: str
    created_at: datetime | None
    last_modified_at: datetime | None
    is_draft: bool | None
    is_signed_clear_text: bool | None
    is_opaque_signed_or_encrypted: bool | None
    is_sender_unverified: bool | None
    has_quoted_text: bool | None
    is_quoted_text_changed: bool | None
    unsubscribe_enabled: bool | None
    safe_links_wrapped: bool | None
    safe_links_intra_org: bool | None
    unique_body_hash_key: str | None = None
    unique_body_is_truncated: bool | None = None
    unique_body_value_state: str = "absent"
    unique_and_full_body_identical: bool | None = None


@dataclass(frozen=True)
class MessageMention:
    account_id: str
    item_id: str
    observed_at: str
    position: int
    created_at: datetime
    mention_id: str | None
    creator_name: str | None
    creator_address: str | None
    creator_address_redacted: bool
    mentioned_name: str | None
    mentioned_address: str | None
    mentioned_address_redacted: bool


def _message_mentions(data, account, item, observed_at):
    entries = [node for node in data if tag(node) == "FullMention"]
    for position, node in enumerate(entries, 1):
        entry = fields(node)
        created = sync_timestamp(entry.get("CreatedDateTime", ""))
        creators = [fields(child) for child in node if tag(child) == "CreatedBy"]
        mentioned = [fields(child) for child in node if tag(child) == "Mentioned"]
        if created is None or len(creators) != 1 or len(mentioned) != 1:
            continue
        creator, person = creators[0], mentioned[0]
        creator_address, mentioned_address = creator.get("Address", ""), person.get("Address", "")
        yield MessageMention(
            account, item, observed_at, position, created, visible_value(entry.get("Id")),
            visible_value(creator.get("Name")), visible_value(creator_address), is_diagnostic_token(creator_address),
            visible_value(person.get("Name")), visible_value(mentioned_address), is_diagnostic_token(mentioned_address),
        )


@dataclass(frozen=True)
class ObservedRecipient:
    kind: str
    name: str
    address: str


@dataclass(frozen=True, slots=True)
class ObservedAttachment:
    account_id: str
    item_id: str
    attachment_id: str
    name: str | None
    name_is_redacted: bool
    media_type: str | None
    size_bytes: int | None
    inline: bool | None
    content_id: str | None
    observed_at: str


@dataclass(frozen=True)
class MessageMetadata:
    sent_at: datetime | None
    received_at: datetime | None
    has_attachment: bool | None
    pinned: bool | None
    importance: str | None
    internet_message_id: str | None = None
    conversation_id: str | None = None
    thread_id: str | None = None
    replied: bool | None = None
    forwarded: bool | None = None
    from_name: str | None = None
    from_address: str | None = None
    unread_count: int | None = None
    flagged: bool | None = None
    has_draft: bool | None = None
    read_receipt_requested: bool | None = None
    read_receipt_pending: bool | None = None
    sender_is_me: bool | None = None
    reported_size_bytes: int | None = None
    focused_classification: str | None = None
    external_sender: bool | None = None
    opaque_signed_or_encrypted: bool | None = None
    follow_up_status: str | None = None
    follow_up_completed_at: datetime | None = None
    reminder_is_set: bool | None = None
    reminder_next_at: datetime | None = None
    reminder_due_at: datetime | None = None
    subject: str | None = None
    _conversation_index_token: str | None = field(default=None, repr=False)


def boolean(value):
    return {"0": False, "1": True}.get(value)


@dataclass(frozen=True)
class FolderObservation:
    account_id: str
    item_id: str
    folder_id: str
    folder_name: str | None
    display_time: datetime
    observed_at: str
    metadata: MessageMetadata


@dataclass(frozen=True, slots=True)
class FolderCatalogEntry:
    account_id: str
    folder_id: str
    parent_id: str | None
    name: str | None
    folder_type: str | None
    observed_at: str
    navigable: bool | None = None
    total_count: int | None = None
    sort_position: str | None = None
    response_position: int | None = None
    unread_count: int | None = None
    response_order_key: str | None = None


@dataclass(frozen=True, slots=True)
class RecipientHistoryCoverage:
    account_id: str
    item_id: str
    observations: int
    omitted_observations: int
    visible_observations: int
    redacted_observations: int
    distinct_explicit_lists: int
    conflicting_timestamps: int


class SyncFolderIndex:
    """Corroborate a single HxStore Message-ID candidate with a display timestamp."""

    def __init__(self, profile: Path):
        self._by_message_id = defaultdict(dict)
        self._folders = {}
        self._recipients = {}
        self._redacted_recipients = {}
        self._recipient_tokens = {}
        self._recipient_history = defaultdict(lambda: defaultdict(set))
        self._reply_to_history = defaultdict(set)
        self._reply_reference_states = {}
        self._attachments = {}
        self._meeting_references = {}
        self._message_data = {}
        self._message_properties = {}
        self._mentions = set()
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
        views = [fields(node) for node in root.iter() if tag(node) == "View"]
        order_key = hashlib.sha256("\0".join(view.get("ImmId", "") for view in views).encode()).hexdigest()
        for position, info in enumerate(views):
            key = (account, info.get("ImmId"))
            label = info.get("DisplayName", "")
            if not label or is_diagnostic_token(label):
                label = WELL_KNOWN_FOLDERS.get(info.get("Type"))
            if key[1]:
                parent_id = visible_value(info.get("ImmParentId"))
                parent_id = parent_id if parent_id != key[1] else None
                raw_total = info.get("TotalCount", "")
                raw_unread = info.get("UnreadCount", "")
                entry = FolderCatalogEntry(
                    account, key[1], parent_id, label, visible_value(info.get("Type")), stamp,
                    boolean(info.get("Navigable")),
                    int(raw_total) if raw_total.isascii() and raw_total.isdecimal() and len(raw_total) <= 10 else None,
                    visible_value(info.get("SortPosition_Substrate")),
                    position,
                    int(raw_unread) if raw_unread.isascii() and raw_unread.isdecimal() and len(raw_unread) <= 10 else None,
                    order_key,
                )
                previous = self._folders.get(key)
                if previous is None or stamp > previous.observed_at:
                    self._folders[key] = entry
                elif stamp == previous.observed_at and previous != entry:
                    self._folders[key] = FolderCatalogEntry(
                        account, key[1],
                        parent_id if parent_id == previous.parent_id else None,
                        label if label == previous.name else None,
                        entry.folder_type if entry.folder_type == previous.folder_type else None,
                        stamp,
                        entry.navigable if entry.navigable == previous.navigable else None,
                        entry.total_count if entry.total_count == previous.total_count else None,
                        entry.sort_position if entry.sort_position == previous.sort_position else None,
                        entry.response_position if entry.response_position == previous.response_position else None,
                        entry.unread_count if entry.unread_count == previous.unread_count else None,
                        entry.response_order_key if entry.response_order_key == previous.response_order_key else None,
                    )

    def folder_catalog(self):
        """Return dated, account-scoped folder observations with explicit parents."""
        return tuple(self._folders.values())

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
            data_fields = fields(data)
            if not item or item != data_fields.get("ImmId"):
                continue
            key = (account, item)
            property_time = utc_time(stamp)
            if property_time is not None and context.get("StatusCode") in (None, "Success", "Ok"):
                unique_nodes = [node for node in data if tag(node) == "UniqueBody"]
                unique_body = fields(unique_nodes[0]) if len(unique_nodes) == 1 else {}
                self._mentions.update(_message_mentions(data, account, item, property_time.isoformat()))
                properties = MessageProperties(
                    account, item, property_time.isoformat(),
                    sync_timestamp(data_fields.get("CreatedTime", "")),
                    sync_timestamp(data_fields.get("LastModifiedTime", "")),
                    boolean(data_fields.get("Draft")), boolean(data_fields.get("IsSignedClearText")),
                    boolean(data_fields.get("IsOpaqueSignedOrEncrypted")),
                    boolean(data_fields.get("IsSenderUnverified_Substrate")),
                    boolean(data_fields.get("HasQuotedText")), boolean(data_fields.get("IsQuotedTextChanged")),
                    boolean(data_fields.get("UnsubscribeFromMailingListEnabled")),
                    boolean(data_fields.get("AntispamSafeLinksWrappedUrls_Substrate")),
                    boolean(data_fields.get("AntispamSafelinksIsIntraOrgEmail_Substrate")),
                    visible_value(unique_body.get("BodyHashKey")),
                    boolean(unique_body.get("IsTruncated")),
                    _body_value_state(unique_nodes),
                    boolean(data_fields.get("IsUniqueAndFullBodyIdentical")),
                )
                previous = self._message_properties.get(key)
                if previous is None or property_time > previous[0]:
                    self._message_properties[key] = property_time, properties
                elif property_time == previous[0] and properties != previous[1]:
                    self._message_properties[key] = property_time, None
            parents = [visible_value(fields(node).get("Id")) for node in data if tag(node) == "InReplyToId"]
            in_reply_to = parents[0] if len(parents) == 1 and parents[0] != item else None
            reply_to = []
            redacted_reply_to = []
            for node in data:
                if tag(node) != "ReplyTo":
                    continue
                person = fields(node)
                address = person.get("EmailAddress", "")
                if is_diagnostic_token(address):
                    redacted_reply_to.append(address)
                elif address:
                    name = visible_value(person.get("DisplayName")) or ""
                    reply_to.append(ObservedRecipient("reply_to", name, address))
            if property_time is not None and context.get("StatusCode") in (None, "Success", "Ok"):
                self._reply_to_history[key].add((
                    property_time, len({entry.address.casefold() for entry in reply_to}), len(redacted_reply_to),
                ))
            body_nodes = [node for node in data if tag(node) == "FullBody"]
            full_body = fields(body_nodes[0]) if len(body_nodes) == 1 else {}
            body_state = _body_value_state(body_nodes)
            bounds = []
            if len(body_nodes) == 1:
                for node in body_nodes[0]:
                    if tag(node) != "HeaderBodyFragments":
                        continue
                    fragment = fields(node)
                    offsets = [fragment.get(key, "") for key in ("Start", "End")]
                    if all(value.isascii() and value.isdecimal() and len(value) <= 18 for value in offsets):
                        begin, end = map(int, offsets)
                        if begin <= end:
                            bounds.append((begin, end))
            reaction_type = data_fields.get("OwnerReactionType_Substrate")
            observed = MessageDataObservation(
                sync_timestamp(data_fields.get("ReceivedTime", "")),
                boolean(data_fields.get("Read")),
                boolean(data_fields.get("IsPartial")),
                boolean(data_fields.get("IsTruncated")),
                stamp,
                network_id(data_fields.get("NetworkMessageId_Substrate")),
                in_reply_to,
                tuple(dict.fromkeys(reply_to)),
                len(redacted_reply_to),
                tuple(sorted(redacted_reply_to)),
                full_body_hash_key=visible_value(full_body.get("BodyHashKey")),
                full_body_is_truncated=boolean(full_body.get("IsTruncated")),
                owner_reaction_type_is_redacted=is_diagnostic_token(reaction_type) if reaction_type else None,
                _owner_reaction_type=reaction_type or None,
                full_body_value_state=body_state,
                full_body_fragment_bounds=tuple(bounds),
            )
            previous_data = self._message_data.get(key)
            if previous_data is None or stamp > previous_data[0]:
                self._message_data[key] = (stamp, observed)
            elif stamp == previous_data[0] and observed != previous_data[1]:
                self._message_data[key] = (stamp, None)
            self._record_attachments(data, account, item, stamp)
            # Absence of recipient elements can mean the response omitted them.
            recipients = []
            redactions = {}
            tokens = []
            for node in data:
                kind = tag(node).lower()
                if kind not in ("to", "cc", "bcc"):
                    continue
                person = fields(node)
                address = person.get("EmailAddress", "")
                if is_diagnostic_token(address):
                    redactions[kind] = redactions.get(kind, 0) + 1
                    tokens.append((kind, address))
                elif address:
                    display_name = person.get("DisplayName", "")
                    if is_diagnostic_token(display_name):
                        display_name = ""
                    recipients.append(ObservedRecipient(kind, display_name, address))
            if property_time is not None and context.get("StatusCode") in (None, "Success", "Ok"):
                snapshot = tuple(sorted(
                    [(role, token, True) for role, token in tokens]
                    + [(entry.kind, entry.address.casefold(), False) for entry in recipients]
                ))
                self._recipient_history[key][property_time].add(snapshot)
            if redactions or recipients:
                previous = self._redacted_recipients.get(key)
                counts = tuple(sorted(redactions.items()))
                token_observation = tuple(sorted(tokens))
                previous_tokens = self._recipient_tokens.get(key)
                if previous_tokens is None or stamp > previous_tokens[0]:
                    self._recipient_tokens[key] = stamp, token_observation
                elif stamp == previous_tokens[0] and token_observation != previous_tokens[1]:
                    self._recipient_tokens[key] = stamp, ()

                if previous is None or stamp > previous[0]:
                    self._redacted_recipients[key] = (stamp, counts)
                elif stamp == previous[0] and previous[1] != counts:
                    self._redacted_recipients[key] = (stamp, ())
            if not recipients:
                continue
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
            if tag(header) == "MessageHeader" and context.get("StatusCode") in (None, "Success", "Ok"):
                references = {(node.text or "").strip() for node in header if tag(node) == "InReplyTo_Substrate"}
                if references:
                    if len(references) > 1:
                        state = "ambiguous"
                    else:
                        reference = next(iter(references))
                        state = "redacted" if is_diagnostic_token(reference) else "visible" if reference else "empty"
                    key = account, item
                    prior = self._reply_reference_states.get(key)
                    if prior is None or stamp > prior[0]:
                        self._reply_reference_states[key] = stamp, state
                    elif stamp == prior[0] and state != prior[1]:
                        self._reply_reference_states[key] = stamp, "ambiguous"
            if context.get("StatusCode") == "Success":
                meeting = [fields(node) for node in header if tag(node) == "MeetingHeader"]
                reference = visible_value(meeting[0].get("CalendarItemReferenceId")) if len(meeting) == 1 else None
                if reference:
                    key = account, item
                    previous = self._meeting_references.get(key)
                    when = utc_time(stamp)
                    if when and (previous is None or when > previous[0]):
                        self._meeting_references[key] = when, reference
                    elif previous and when == previous[0] and previous[1] != reference:
                        self._meeting_references[key] = when, None
            catalog = self._folders.get((account, folder_id))
            timestamp = utc_time(info.get("DisplayTime", ""))
            from_node = next((node for node in header if tag(node) == "From"), None)
            sender = fields(from_node) if from_node is not None else {}
            flag_nodes = [node for node in header if tag(node) == "Flag_Substrate"]
            flag = fields(flag_nodes[0]) if len(flag_nodes) == 1 else {}
            flag_status = {
                "NotFlagged (0)": "Not flagged", "Complete (1)": "Complete", "Flagged (2)": "Flagged",
            }.get(flag.get("FlagStatus_Substrate"))
            size = info.get("Size", "")
            unread = info.get("UnReadCount", "")
            unread_count = int(unread) if unread.isascii() and unread.isdecimal() and len(unread) <= 9 else None
            observation = (
                FolderObservation(
                    account, item, folder_id, catalog.name, timestamp, stamp,
                    MessageMetadata(
                        sync_timestamp(info.get("SentTime", "")),
                        sync_timestamp(info.get("ReceivedOrRenewTime", "")),
                        boolean(info.get("HasAttachment")),
                        boolean(info.get("IsPinned")),
                        visible_value(info.get("Importance")),
                        visible_value(mid),
                        visible_value(info.get("ImmConversationId")),
                        visible_value(info.get("ImmThreadId")),
                        boolean(info.get("IsRepliedMail")),
                        boolean(info.get("IsForwardedMail")),
                        visible_value(sender.get("DisplayName")),
                        visible_value(sender.get("EmailAddress")),
                        unread_count,
                        boolean(info.get("Flagged")),
                        boolean(info.get("HasDraft")),
                        boolean(info.get("IsReadReceiptRequested")),
                        boolean(info.get("IsReadReceiptPending")),
                        boolean(sender.get("IsMe")),
                        int(size) if size.isascii() and size.isdecimal() and len(size) <= 18 else None,
                        {"Focused (0)": "Focused", "Other (1)": "Other"}.get(info.get("FocusedClassification")),
                        boolean(info.get("IsExternalSender_Substrate")),
                        boolean(info.get("IsOpaqueSignedOrEncrypted")),
                        flag_status,
                        sync_timestamp(flag.get("CompleteDate_Substrate", "")),
                        boolean(flag.get("ReminderIsSet_Substrate")),
                        sync_timestamp(flag.get("ReminderNextTime", "")),
                        sync_timestamp(flag.get("ReminderDueBy_Substrate", "")),
                        subject=visible_value(info.get("Subject")),
                        _conversation_index_token=info.get("ConversationIndex_Substrate") or None,
                    ),
                )
                if catalog and timestamp else None
            )
            key = (account, item)
            previous = self._by_message_id[mid].get(key)
            if previous is None or stamp > previous[0]:
                self._by_message_id[mid][key] = (stamp, observation)
            elif stamp == previous[0] and previous[1] != observation:
                self._by_message_id[mid][key] = (stamp, None)

    def header_observations(self):
        """Yield the latest unambiguous header observation per account and item."""
        latest = {}
        for bucket in self._by_message_id.values():
            for key, (stamp, observation) in bucket.items():
                previous = latest.get(key)
                if previous is None or stamp > previous[0]:
                    latest[key] = stamp, observation
                elif stamp == previous[0] and observation != previous[1]:
                    latest[key] = stamp, None
        for _, observation in latest.values():
            if observation is not None:
                yield observation

    def iter_conversation_index_groups(self):
        """Yield account-scoped groups of item IDs without exposing opaque tokens."""
        groups = defaultdict(set)
        for row in self.header_observations():
            token = row.metadata._conversation_index_token
            if token:
                groups[row.account_id, token].add(row.item_id)
        for (account, _), items in groups.items():
            if len(items) > 1:
                yield account, tuple(sorted(items))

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


    def resolve_with_message_times(self, message_ids, sent_at, received_at, display_time=None):
        """Corroborate one sync identity with exact, distinct sent and received times."""
        if sent_at is None or received_at is None or sent_at == received_at:
            return None
        candidates = {
            observation
            for message_id in set(message_ids)
            for _, observation in self._by_message_id.get(message_id, {}).values()
            if observation is not None
            and observation.metadata.sent_at == sent_at
            and observation.metadata.received_at == received_at
            and (display_time is None or observation.display_time == display_time)
        }
        return next(iter(candidates)) if len(candidates) == 1 else None

    def recipients(self, observation):
        """Return the last explicit recipient observation for a corroborated item."""
        return self._recipients.get((observation.account_id, observation.item_id), (None, ()))


    def _record_attachments(self, data, account, item, stamp):
        attachments = {}
        for node in data:
            if tag(node) != "Attachment":
                continue
            info = fields(node)
            attachment_id = visible_value(info.get("ImmId"))
            if not attachment_id:
                continue
            parent_id = visible_value(info.get("ImmMessageId"))
            if parent_id and parent_id != item:
                continue
            size = info.get("Size", "")
            name = info.get("Name", "")
            attachment = ObservedAttachment(
                account, item, attachment_id, visible_value(name), is_diagnostic_token(name),
                visible_value(info.get("Type")),
                int(size) if size.isascii() and size.isdecimal() and len(size) <= 18 else None,
                boolean(info.get("Inline")), visible_value(info.get("ContentId")), stamp,
            )
            if attachment_id in attachments and attachments[attachment_id] != attachment:
                return
            attachments[attachment_id] = attachment
        if not attachments:
            return
        key = account, item
        previous = self._attachments.get(key)
        if previous is None or stamp > previous[0]:
            self._attachments[key] = stamp, attachments
        elif stamp == previous[0] and attachments != previous[1]:
            self._attachments[key] = stamp, {}

    def meeting_reference(self, observation) -> str | None:
        """Return an explicit calendar reference for a corroborated mail item."""
        return self._meeting_references.get((observation.account_id, observation.item_id), (None, None))[1]

    def attachment_observations(self):
        """Return attachment descriptors from corroborated message data."""
        for _, attachments in self._attachments.values():
            yield from attachments.values()

    def reaction_confirmation(self, account_id, item_id, token, acknowledged_at):
        """Return the latest matching state timestamp, keeping the token private."""
        _, data = self._message_data.get((account_id, item_id), (None, None))
        if data is None or data._owner_reaction_type != token:
            return None
        observed = utc_time(data.observed_at)
        acknowledged = utc_time(acknowledged_at)
        return observed.isoformat() if observed and acknowledged and observed > acknowledged else None

    def reply_reference_state(self, account_id, item_id):
        """Return the observed state without exporting a diagnostic reference token."""
        return self._reply_reference_states.get((account_id, item_id), (None, None))

    def reply_to_tokens(self, account_id, item_id):
        """Return the latest unambiguous Reply-To placeholders for a corroborated item."""
        _, data = self._message_data.get((account_id, item_id), (None, None))
        return data._redacted_reply_to_tokens if data else ()

    def recipient_tokens(self, account_id, item_id):
        """Return exact redaction tokens from an unambiguous sync observation."""
        return self._recipient_tokens.get((account_id, item_id), (None, ()))[1]

    def reply_to_history_coverage(self):
        """Yield distinct dated Reply-To count observations without addresses or tokens."""
        for (account, item), snapshots in self._reply_to_history.items():
            yield (account, item, len(snapshots),
                   sum(visible > 0 for _, visible, _ in snapshots),
                   sum(redacted > 0 for _, _, redacted in snapshots),
                   sum(visible == redacted == 0 for _, visible, redacted in snapshots))

    def recipient_history_coverage(self):
        """Count dated recipient-list observations without exposing any list values."""
        for (account, item), by_time in self._recipient_history.items():
            snapshots = [snapshot for variants in by_time.values() for snapshot in variants]
            yield RecipientHistoryCoverage(
                account, item, len(snapshots), sum(not snapshot for snapshot in snapshots),
                sum(any(not redacted for _, _, redacted in snapshot) for snapshot in snapshots),
                sum(any(redacted for _, _, redacted in snapshot) for snapshot in snapshots),
                len({snapshot for snapshot in snapshots if snapshot}),
                sum(sum(bool(snapshot) for snapshot in variants) > 1 for variants in by_time.values()),
            )

    def recipient_redactions(self, observation):
        """Count placeholder entries by role without retaining the tokens."""
        return self._redacted_recipients.get((observation.account_id, observation.item_id), (None, ()))

    def message_mentions(self):
        """Yield dated typed mention observations without retaining diagnostic tokens."""
        return iter(self._mentions)

    def message_properties(self):
        """Yield the latest agreeing typed message properties for each account and item."""
        for _, properties in self._message_properties.values():
            if properties is not None:
                yield properties

    def data_observation(self, observation):
        """Return read and body-state metadata for the corroborated immutable item."""
        return self._message_data.get((observation.account_id, observation.item_id), (None, None))[1]


def resolve_recipient_token_sets(witnesses):
    """Resolve exact tokens using complete address sets from distinct items.

    Each group represents a one-to-one correspondence between the tokens and
    addresses on that item. Propagate only assignments independently observed
    on at least two items. Discard derived assignments on contradictory evidence.
    """
    candidates = {}
    items = defaultdict(set)
    groups = defaultdict(set)
    for account, item, token, addresses in witnesses:
        key = account, token
        groups[account, item, frozenset(addresses)].add(key)
        if key in candidates:
            candidates[key].intersection_update(addresses)
        else:
            candidates[key] = set(addresses)
        items[key].add(item)

    def resolved(options):
        return {
            key: next(iter(addresses))
            for key, addresses in options.items()
            if len(addresses) == 1 and len(items[key]) >= 2
        }

    original = resolved(candidates)
    usable_groups = [
        keys for (_, _, addresses), keys in groups.items()
        if len(keys) == len(addresses) and all(candidates[key] for key in keys)
    ]
    while True:
        fixed = resolved(candidates)
        narrowed = {key: addresses.copy() for key, addresses in candidates.items()}
        for group in usable_groups:
            assigned = [fixed[key] for key in group if key in fixed]
            if len(assigned) != len(set(assigned)):
                return original
            for key in group - fixed.keys():
                narrowed[key].difference_update(assigned)
                if not narrowed[key]:
                    return original
        if narrowed == candidates:
            return fixed
        candidates = narrowed


@dataclass(frozen=True, slots=True)
class WellKnownFolderObservation:
    account_id: str
    source_folder_id: str
    folder_type: str
    created_at: str
    observed_at: str


def iter_well_known_folder_observations(profile: Path):
    """Read GetFolderList entries in their own folder ID namespace."""
    for path in (profile / "Osa").rglob("*.GetFolderList.*.res.xmlgz"):
        root = read_response(path)
        if root is None:
            continue
        context = fields(root)
        account = visible_value(context.get("AccountId"))
        observed = utc_time(context.get("LogTime", ""))
        if not account or observed is None or context.get("StatusCode") != "Ok":
            continue
        for node in root.iter():
            if tag(node) != "Folder":
                continue
            item = fields(node)
            ident = visible_value(item.get("Id"))
            kind = visible_value(item.get("Type"))
            created = sync_timestamp(item.get("CreatedTime", ""))
            if ident and kind and created and created <= observed:
                yield WellKnownFolderObservation(account, ident, kind, created.isoformat(), observed.isoformat())


@dataclass(frozen=True, slots=True)
class SearchFolderObservation:
    account_id: str
    search_folder_id: str
    folder_type: str
    total_count: int
    unread_count: int
    observed_at: str


def iter_search_folder_observations(profile: Path):
    """Read counts for explicitly identified search folders in successful responses."""
    for path in (profile / "Osa").rglob("*.GetFolder.*.res.xmlgz"):
        root = read_response(path)
        if root is None:
            continue
        context = fields(root)
        account = visible_value(context.get("AccountId"))
        observed = utc_time(context.get("LogTime", ""))
        if not account or observed is None or context.get("StatusCode") != "Success":
            continue
        for node in root.iter():
            if tag(node) != "SearchFolders_Substrate":
                continue
            data = fields(node)
            ident = visible_value(data.get("SearchFolderId_Substrate"))
            kind = visible_value(data.get("SearchFolderType_Substrate"))
            counts = [data.get(key, "") for key in ("TotalCount", "UnreadCount")]
            if not ident or not kind or not all(v.isascii() and v.isdecimal() and len(v) <= 9 for v in counts):
                continue
            total, unread = map(int, counts)
            if unread <= total:
                yield SearchFolderObservation(account, ident, kind, total, unread, observed.isoformat())


@dataclass(frozen=True, slots=True)
class FavoriteFolder:
    account_id: str
    folder_id: str
    position: int
    observed_at: str


def iter_favorite_folders(profile: Path):
    """Yield the latest unambiguous favorites snapshot per account."""
    latest = {}
    for path in (profile / "Osa").rglob("*.GetFavoriteItem.*.res.xmlgz"):
        root = read_response(path)
        if root is None:
            continue
        context = fields(root)
        account = visible_value(context.get("AccountId"))
        observed = utc_time(context.get("LogTime", ""))
        payloads = [node for node in root if tag(node) == "GetFavoriteItem"]
        if not account or observed is None or context.get("StatusCode") != "Success" or len(payloads) != 1:
            continue
        rows = {}
        positions = set()
        for node in payloads[0]:
            if tag(node) != "FavoriteFolder":
                continue
            data = fields(node)
            ident = visible_value(data.get("ImmId"))
            position = data.get("HeterogeneousFavoriteIndex", "")
            if not ident or ident in rows or not position.isascii() or not position.isdecimal() or len(position) > 9:
                break
            index = int(position)
            if index in positions:
                break
            positions.add(index)
            rows[ident] = FavoriteFolder(account, ident, index, observed.isoformat())
        else:
            previous = latest.get(account)
            if previous is None or observed > previous[0]:
                latest[account] = observed, rows
            elif observed == previous[0] and rows != previous[1]:
                latest[account] = observed, {}
    for _, rows in latest.values():
        yield from sorted(rows.values(), key=lambda row: row.position)


@dataclass(frozen=True, slots=True)
class SearchMessageObservation:
    account_id: str
    item_id: str
    internet_message_id: str | None
    folder_id: str | None
    display_at: str
    observed_at: str
    sent_at: str | None = None
    conversation_id: str | None = None
    has_attachment: bool | None = None
    received_or_renewed_at: str | None = None
    message_class: str | None = None
    reported_size_bytes: int | None = None
    replied: bool | None = None
    forwarded: bool | None = None
    preview_state: str = "unavailable"
    thread_id: str | None = None
    unread_count: int | None = None
    read_receipt_requested: bool | None = None
    read_receipt_pending: bool | None = None
    last_modified_at: str | None = None
    importance: str | None = None
    pinned: bool | None = None
    flagged: bool | None = None
    external_sender: bool | None = None
    mentioned_me: bool | None = None


def iter_search_message_observations(profile: Path):
    """Read explicitly typed message results without retaining search terms or previews."""
    for path in (profile / "Osa").rglob("*.SubstrateSearchQueryV2.*.res.xmlgz"):
        root = read_response(path)
        if root is None:
            continue
        context = fields(root)
        account = visible_value(context.get("AccountId"))
        observed = utc_time(context.get("LogTime", ""))
        if not account or observed is None or context.get("StatusCode") != "Success":
            continue
        for node in root.iter():
            if tag(node) != "MessageResult":
                continue
            headers = [child for child in node if tag(child) == "MessageHeader"]
            if len(headers) != 1:
                continue
            header = fields(headers[0])
            item = visible_value(header.get("ImmId"))
            display = sync_timestamp(header.get("DisplayTime", ""))
            views = [fields(child) for child in headers[0] if tag(child) == "ViewId"]
            folder = visible_value(views[0].get("ImmId")) if len(views) == 1 else None
            if item and display:
                sent = sync_timestamp(header.get("SentTime", ""))
                received = sync_timestamp(header.get("ReceivedOrRenewTime", ""))
                modified = sync_timestamp(header.get("LastModifiedTime", ""))
                size = header.get("Size", "")
                unread = header.get("UnReadCount", "")
                preview = header.get("Preview", "")
                preview_state = "redacted" if is_diagnostic_token(preview) else "visible" if preview else "unavailable"
                yield SearchMessageObservation(
                    account, item, visible_value(header.get("InternetMessageId")), folder,
                    display.isoformat(), observed.isoformat(), sent.isoformat() if sent else None,
                    visible_value(header.get("ImmConversationId")), boolean(header.get("HasAttachment")),
                    received.isoformat() if received else None,
                    visible_value(header.get("ItemClass_Substrate")),
                    int(size) if size.isascii() and size.isdecimal() and len(size) <= 18 else None,
                    boolean(header.get("IsRepliedMail")), boolean(header.get("IsForwardedMail")), preview_state,
                    visible_value(header.get("ImmThreadId")),
                    int(unread) if unread.isascii() and unread.isdecimal() and len(unread) <= 18 else None,
                    boolean(header.get("IsReadReceiptRequested")), boolean(header.get("IsReadReceiptPending")),
                    last_modified_at=modified.isoformat() if modified else None,
                    importance=visible_value(header.get("Importance")),
                    pinned=boolean(header.get("IsPinned")), flagged=boolean(header.get("Flagged")),
                    external_sender=boolean(header.get("IsExternalSender_Substrate")),
                    mentioned_me=boolean(header.get("MentionedMe")),
                )
