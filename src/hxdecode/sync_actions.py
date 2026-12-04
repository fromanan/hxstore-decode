"""Decode acknowledged message actions from paired local sync logs."""

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from hxdecode.sync_folders import boolean, fields, read_response, tag, utc_time, visible_value


@dataclass(frozen=True, slots=True)
class MessageAction:
    account_id: str
    request_guid: str
    item_id: str
    operation: str
    value: bool
    observed_at: str
    destination_folder_id: str | None = None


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
        yield account, guid, stamp.isoformat(), payloads[0], reply_payloads[0]


def iter_message_actions(profile: Path):
    root = profile / "Osa"
    for operation, payload_tag in (
        ("FlagMessage", "FlagMessage"), ("MarkMessageRead", "MarkMessageRead"),
        ("MoveMessage", "MoveMessage"), ("UpdateReaction", "UpdateReaction_Substrate"),
        ("DeleteMessage", "DeleteMessage"),
    ):
        for account, guid, observed_at, payload, _ in _iter_acknowledged_requests(root, operation, payload_tag):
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
                    yield MessageAction(account, guid, item, operation, value, observed_at, destination)

@dataclass(frozen=True, slots=True)
class FolderReadAction:
    account_id: str
    request_guid: str
    folder_id: str
    is_read: bool
    observed_at: str


def iter_folder_read_actions(profile: Path):
    """Yield explicit folder-wide operations without attributing them to individual messages."""
    for account, guid, observed_at, payload, _ in _iter_acknowledged_requests(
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
    for account, guid, observed_at, request, response in _iter_acknowledged_requests(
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
