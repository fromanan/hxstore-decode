"""Decode acknowledged message actions from paired local sync logs."""

from collections import defaultdict
from collections.abc import Mapping, Set
from dataclasses import dataclass
from pathlib import Path
import re
from uuid import UUID

from hxdecode.sync_folders import boolean, fields, is_diagnostic_token, read_response, sync_timestamp, tag, utc_time, visible_value


@dataclass(frozen=True, slots=True)
class MessageAction:
    account_id: str
    request_guid: str
    item_id: str
    operation: str
    value: bool
    observed_at: str
    destination_folder_id: str | None = None
    reaction_confirmed_at: str | None = None


def _iter_acknowledged_requests(root, operation, payload_tag):
    responses = defaultdict(list)
    for path in root.rglob(f"*.{operation}.*.res.xmlgz"):
        response = read_response(path)
        if response is None:
            continue
        context = fields(response)
        key = context.get("AccountId"), context.get("RequestGuid")
        if all(key):
            responses[key].append((context, [node for node in response if tag(node) == payload_tag]))

    requests = defaultdict(list)
    for path in root.rglob(f"*.{operation}.*.req.xmlgz"):
        request = read_response(path, document_type="request")
        if request is None:
            continue
        context = fields(request)
        key = context.get("AccountId"), context.get("RequestGuid")
        if key in responses:
            requests[key].append(request)

    for (account, guid), matching_requests in requests.items():
        matching_responses = responses[account, guid]
        if len(matching_requests) != 1 or len(matching_responses) != 1:
            continue
        context, reply_payloads = matching_responses[0]
        stamp = utc_time(context.get("LogTime", ""))
        if len(reply_payloads) != 1 or context.get("StatusCode") != "Success" or stamp is None:
            continue
        payloads = [node for node in matching_requests[0] if tag(node) == payload_tag]
        if len(payloads) != 1:
            continue
        requested = utc_time(fields(matching_requests[0]).get("LogTime", ""))
        yield account, guid, stamp.isoformat(), payloads[0], reply_payloads[0], requested


def iter_message_actions(profile: Path, *, sync_folders=None):
    root = profile / "Osa"
    for operation, payload_tag in (
        ("FlagMessage", "FlagMessage"), ("MarkMessageRead", "MarkMessageRead"),
        ("MoveMessage", "MoveMessage"), ("UpdateReaction", "UpdateReaction_Substrate"),
        ("DeleteMessage", "DeleteMessage"),
    ):
        for account, guid, observed_at, payload, _, _ in _iter_acknowledged_requests(root, operation, payload_tag):
            destination = None
            if operation == "MoveMessage":
                if boolean(fields(payload).get("IsCrossMailboxMove_Substrate")) is not False:
                    continue
                destinations = [visible_value(fields(node).get("ImmId")) for node in payload if tag(node) == "ToView"]
                if len(destinations) != 1 or not destinations[0]:
                    continue
                destination = destinations[0]
                value = True
            elif operation == "DeleteMessage":
                if fields(payload).get("DeleteType") != "HardDelete (0)":
                    continue
                value = True
            elif operation == "UpdateReaction":
                reaction_fields = [node for node in payload if tag(node) == "OwnerReactionType_Substrate"]
                if len(reaction_fields) != 1 or not (reaction_fields[0].text or "").strip():
                    continue
                value = True
            else:
                values = [boolean((child.text or "").strip()) for child in payload if tag(child) == "Value"]
                if len(values) != 1 or values[0] is None:
                    continue
                value = values[0]
            items = dict.fromkeys(visible_value((child.text or "").strip())
                                  for child in payload if tag(child) == "ImmId")
            if operation == "UpdateReaction" and len(items) != 1:
                continue
            for item in items:
                if item:
                    confirmed = None
                    if operation == "UpdateReaction" and sync_folders is not None:
                        confirmed = sync_folders.reaction_confirmation(
                            account, item, reaction_fields[0].text.strip(), observed_at,
                        )
                    yield MessageAction(account, guid, item, operation, value, observed_at, destination, confirmed)

@dataclass(frozen=True, slots=True)
class FolderReadAction:
    account_id: str
    request_guid: str
    folder_id: str
    is_read: bool
    observed_at: str


def iter_folder_read_actions(profile: Path):
    """Yield explicit folder-wide operations without attributing them to individual messages."""
    for account, guid, observed_at, payload, _, _ in _iter_acknowledged_requests(
        profile / "Osa", "MarkFolderRead", "MarkFolderRead",
    ):
        folders = [visible_value((node.text or "").strip()) for node in payload if tag(node) == "FolderId"]
        values = [boolean((node.text or "").strip()) for node in payload if tag(node) == "IsRead"]
        if len(folders) == 1 and folders[0] and len(values) == 1 and values[0] is not None:
            yield FolderReadAction(account, guid, folders[0], values[0], observed_at)



@dataclass(frozen=True, slots=True)
class DraftSaveAction:
    account_id: str
    request_guid: str
    draft_item_id: str
    reference_item_id: str | None
    conversation_id: str | None
    draft_type: str | None
    observed_at: str


def iter_draft_save_actions(profile: Path):
    """Yield draft identity and explicit relationships without extracting draft content."""
    for account, guid, observed_at, request, response, _ in _iter_acknowledged_requests(
        profile / "Osa", "SaveDraft", "SaveDraft",
    ):
        sent = fields(request)
        acknowledged = fields(response)
        draft_id = visible_value(acknowledged.get("ImmMessageDraftId"))
        message_id = visible_value(acknowledged.get("ImmMessageId"))
        reference = visible_value(sent.get("ImmReferenceMessageId"))
        if not draft_id or (message_id and message_id != draft_id) or reference == draft_id:
            continue
        yield DraftSaveAction(
            account, guid, draft_id, reference, visible_value(acknowledged.get("ImmConversationId")),
            visible_value(sent.get("DraftType")), observed_at,
        )


@dataclass(frozen=True, slots=True)
class CalendarCategoryUpdate:
    account_id: str
    request_guid: str
    calendar_id: str
    item_id: str
    observed_at: str
    category_names: tuple[str, ...]
    redacted_category_count: int
    catalog_category_ids: tuple[str, ...]


def iter_calendar_category_updates(
    profile: Path, *, category_catalog: Mapping[tuple[str, str], Set[str]] | None = None,
):
    """Yield accepted calendar category lists with corroborated event identity."""
    for account, guid, observed_at, request, response, _ in _iter_acknowledged_requests(
        profile / "Osa", "UpdateEvent", "UpdateEvent",
    ):
        sent = fields(request)
        calendar = visible_value(sent.get("ImmCalendarId"))
        item = visible_value(sent.get("ImmId"))
        lists = [node for node in request if tag(node) == "CategoryList"]
        if not calendar or not item or item != fields(response).get("ImmId") or len(lists) != 1:
            continue
        values = [(node.text or "").strip() for node in lists[0]]
        if any(tag(node) != "Categories" or len(node) for node in lists[0]) or not all(values):
            continue
        names = tuple(dict.fromkeys(value for value in values if visible_value(value)))
        matching_ids = set()
        if category_catalog:
            for value in values:
                ids = category_catalog.get((account, value), ())
                if len(ids) == 1:
                    matching_ids.update(ids)
        yield CalendarCategoryUpdate(account, guid, calendar, item, observed_at, names,
                                     sum(visible_value(value) is None for value in values),
                                     tuple(sorted(matching_ids)))


@dataclass(frozen=True, slots=True)
class FolderMessageObservation:
    account_id: str
    folder_id: str
    item_id: str
    observed_at: str


def iter_folder_message_observations(profile: Path):
    """Yield historical item membership from acknowledged folder enumeration pages."""
    operation = "GetMessageIdInFolderV2"
    payload_tag = "GetMessageIdInFolderV2_Substrate"
    for account, _, observed_at, request, response, _ in _iter_acknowledged_requests(
        profile / "Osa", operation, payload_tag,
    ):
        folders = [visible_value((node.text or "").strip())
                   for node in request if tag(node) == "FolderImmId_Substrate"]
        if len(folders) != 1 or not folders[0] or fields(response).get("SearchFolderId_Substrate"):
            continue
        items = {
            visible_value(fields(node).get("ImmId"))
            for node in response if tag(node) == "MessageIds_Substrate"
        }
        for item in sorted(items - {None}):
            yield FolderMessageObservation(account, folders[0], item, observed_at)


@dataclass(frozen=True, slots=True)
class AttachmentDownloadObservation:
    account_id: str
    attachment_id: str
    observed_at: str
    bytes_reported: int
    request_guid: str | None = None
    requested_at: str | None = None


@dataclass(frozen=True, slots=True)
class AttachmentRangeObservation:
    account_id: str
    attachment_id: str
    observed_at: str
    total_bytes: int
    start_byte: int
    length_bytes: int
    payload_state: str
    request_guid: str | None
    requested_at: str | None

    @property
    def is_full(self):
        return self.start_byte == 0 and self.length_bytes == self.total_bytes


def iter_attachment_range_observations(profile: Path):
    """Yield bounded byte ranges for exact attachment IDs in paired sync logs."""
    for account, guid, stamp, request, response, requested_at in _iter_acknowledged_requests(
        profile / "Osa", "GetAttachment", "GetAttachment",
    ):
        requested = {visible_value((node.text or "").strip()) for node in request if tag(node) == "ImmId"}
        completed_at = utc_time(stamp)
        try:
            request_guid = str(UUID(guid))
        except ValueError:
            request_guid = None
        started = requested_at.isoformat() if requested_at and completed_at and requested_at <= completed_at else None
        for node in response:
            if tag(node) != "Attachment":
                continue
            info = fields(node)
            ident = visible_value(info.get("ImmId"))
            values = [info.get(name, "") for name in ("Start", "Length", "Size")]
            if not ident or ident not in requested or not all(re.fullmatch(r"[0-9]{1,18}", value) for value in values):
                continue
            start, length, total = map(int, values)
            if start + length > total:
                continue
            bodies = [(child.text or "").strip() for child in node if tag(child) == "Body"]
            if len(bodies) > 1:
                state = "ambiguous"
            elif bodies and bodies[0]:
                state = "redacted" if is_diagnostic_token(bodies[0]) else "visible"
            else:
                state = "absent"
            yield AttachmentRangeObservation(account, ident, stamp, total, start, length, state, request_guid, started)


def iter_attachment_download_observations(profile: Path):
    """Yield only full-file attachment responses from paired sync logs."""
    for row in iter_attachment_range_observations(profile):
        if row.is_full:
            yield AttachmentDownloadObservation(
                row.account_id, row.attachment_id, row.observed_at, row.total_bytes, row.request_guid, row.requested_at,
            )


@dataclass(frozen=True, slots=True)
class ReactionActivity:
    account_id: str
    message_id: str
    observed_at: str
    last_reaction_at: str
    reactor_count: int


def iter_reaction_activity(profile: Path):
    """Read dated reaction counts without interpreting opaque sender or reaction fields."""
    for path in (profile / "Osa").rglob("*.GetActivityFeed.*.res.xmlgz"):
        root = read_response(path)
        if root is None:
            continue
        context = fields(root)
        account = visible_value(context.get("AccountId"))
        stamp = utc_time(context.get("LogTime", ""))
        if not account or stamp is None or context.get("StatusCode") != "Success":
            continue
        for node in root.iter():
            if tag(node) != "ReactionActivity_Substrate":
                continue
            info = fields(node)
            ident = visible_value(info.get("MessageId"))
            reaction_at = sync_timestamp(info.get("LastReactionTime_Substrate", ""))
            total = info.get("TotalReactorCount_Substrate", "")
            if ident and reaction_at and total.isascii() and total.isdecimal() and len(total) <= 9:
                yield ReactionActivity(account, ident, stamp.isoformat(), reaction_at.isoformat(), int(total))


_SYNC_LOG_NAME = re.compile(r"\.([A-Za-z][A-Za-z0-9]*)\.\d+\.(req|res)\.xmlgz$")


def iter_sync_request_contexts(profile: Path, request_guids):
    """Yield selected envelopes and typed message or attachment identities."""
    if not request_guids:
        return
    for path in (profile / "Osa").rglob("*.xmlgz"):
        match = _SYNC_LOG_NAME.search(path.name)
        if not match:
            continue
        operation, suffix = match.groups()
        direction = "request" if suffix == "req" else "response"
        root = read_response(path, document_type=direction)
        if root is None:
            continue
        # Read only the top-level envelope metadata.
        context = fields(root)
        try:
            guid = str(UUID(context.get("RequestGuid", "")))
        except ValueError:
            continue
        if guid not in request_guids:
            continue
        account = visible_value(context.get("AccountId"))
        observed = utc_time(context.get("LogTime", ""))
        if account and observed:
            identities = set()
            for node in root.iter():
                kind = tag(node)
                if kind not in {"MessageHeader", "MessageData", "RequestedMessage", "Attachment", "GetAttachment"}:
                    continue
                values = [(child.text or "").strip().lower() for child in node if tag(child) == "ImmId"]
                if len(values) != 1:
                    continue
                ident = values[0]
                if kind in {"Attachment", "GetAttachment"}:
                    if re.fullmatch(r"[0-9a-f]{102}0112001000[0-9a-f]{32}", ident):
                        identities.add((ident[:102], kind, ident))
                elif re.fullmatch(r"[0-9a-f]{102}", ident):
                    identities.add((ident, kind, ""))
            yield guid, account, operation, direction, observed.isoformat(), sorted(identities)
