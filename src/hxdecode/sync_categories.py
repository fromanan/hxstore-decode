"""Read account-scoped category definitions observed in Outlook sync logs."""

from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from hxdecode.sync_folders import fields, is_diagnostic_token, read_response, tag, utc_time, visible_value


@dataclass(frozen=True, slots=True)
class SyncCategory:
    account_id: str
    category_id: str
    name: str | None
    name_is_redacted: bool
    color: str | None
    category_tag: str | None
    observed_at: str


def iter_sync_categories(profile: Path):
    """Yield the newest explicit GetCategoryList snapshot per account."""
    latest = {}
    for path in (profile / "Osa").rglob("*.GetCategoryList.*.res.xmlgz"):
        root = read_response(path)
        if root is None:
            continue
        context = fields(root)
        account = visible_value(context.get("AccountId"))
        stamp = utc_time(context.get("LogTime", ""))
        containers = [child for child in root if tag(child) == "Content"]
        if not account or stamp is None or context.get("StatusCode") != "Ok" or len(containers) != 1:
            continue
        categories = {}
        for node in containers[0]:
            if tag(node) != "Category":
                continue
            item = fields(node)
            ident = visible_value(item.get("Id"))
            if not ident:
                continue
            name = item.get("Name", "")
            category = SyncCategory(account, ident, visible_value(name), is_diagnostic_token(name),
                                    visible_value(item.get("Color")), visible_value(item.get("Tag")),
                                    stamp.isoformat())
            if ident in categories and categories[ident] != category:
                break
            categories[ident] = category
        else:
            previous = latest.get(account)
            if previous is None or stamp > previous[0]:
                latest[account] = stamp, categories
            elif stamp == previous[0] and categories != previous[1]:
                latest[account] = stamp, {}
    for _, categories in latest.values():
        yield from categories.values()


@dataclass(frozen=True, slots=True)
class MasterCategory:
    account_id: str
    category_id: str
    label: str
    color: str | None
    observed_at: str

    @property
    def id_is_redacted(self) -> bool:
        return is_diagnostic_token(self.category_id)


def iter_master_categories(profile: Path):
    """Yield the latest successful, unambiguous master category snapshot per account."""
    latest = {}
    for path in (profile / "Osa").rglob("*.GetMasterCategoryList.*.res.xmlgz"):
        root = read_response(path)
        if root is None:
            continue
        context = fields(root)
        account = visible_value(context.get("AccountId"))
        stamp = utc_time(context.get("LogTime", ""))
        containers = [node for node in root if tag(node) == "GetMasterCategoryList"]
        if not account or stamp is None or context.get("StatusCode") != "Success" or len(containers) != 1:
            continue

        entries = {}
        observed_at = stamp.isoformat()
        for node in containers[0]:
            if tag(node) != "MasterCategoryList":
                continue
            info = fields(node)
            ident = info.get("Id")
            label = info.get("CategoryName")
            if not ident or not label:
                break
            entry = MasterCategory(account, ident, label, visible_value(info.get("Color")), observed_at)
            if ident in entries and entries[ident] != entry:
                break
            entries[ident] = entry
        else:
            previous = latest.get(account)
            if previous is None or stamp > previous[0]:
                latest[account] = stamp, entries
            elif stamp == previous[0] and entries != previous[1]:
                latest[account] = stamp, {}
    for _, entries in latest.values():
        yield from entries.values()


_CATEGORY_PROPERTY_NAMES = frozenset({
    "category", "categories", "categoryid", "categoryids", "keywords", "pidnamekeywords",
    "item:categories", "urn:schemas:mailheader:keywords",
})
_PROPERTY_NAME_KEYS = frozenset({"propertyname", "fielduri"})
_PROPERTY_REFERENCE_TAGS = frozenset({"property", "extendedproperty", "extendedfielduri", "fielduri"})


def _has_named_category_property(node, name, attributes, parent_name):
    def is_category_property(value):
        return (value or "").strip().casefold() in _CATEGORY_PROPERTY_NAMES

    named_field = name.casefold() in _PROPERTY_NAME_KEYS or (
        name.casefold() == "name" and parent_name.casefold() in _PROPERTY_REFERENCE_TAGS
    )
    if named_field and not len(node) and is_category_property(node.text):
        return True
    for key, value in attributes:
        if key.casefold() in _PROPERTY_NAME_KEYS or (
            key.casefold() == "name" and name.casefold() in _PROPERTY_REFERENCE_TAGS
        ):
            if is_category_property(value):
                return True
    return False


def audit_sync_category_fields(profile: Path):
    """Count category-like fields by typed context without reading category values."""
    counts = Counter()
    mail_tags = {
        "MessageHeader", "NewMessageHeader", "UpdatedMessageHeader", "MessageData", "MessageResult",
        "FlattenedMessage", "GetMessage", "GetMessageHeaderById", "GetMessageHeaderInFolder",
        "GetMessageHeaders", "GetMessageIdInFolderV2", "MessageResultSet",
    }
    mail_actions = {
        "FlagMessage", "MarkMessageRead", "MoveMessage", "DeleteMessage", "UpdateReaction",
        "SaveDraft", "SendMessage", "UpdateMessage", "SetMessageProperties",
        "AddMessageCategory", "RemoveMessageCategory", "SetMessageCategories", "UpdateMessageCategories",
    }
    calendar_tags = {"Appointment", "AppointmentHeader", "AppointmentBody", "UpdateEvent",
                     "GetAppointmentBody", "SyncAppointmentHeader"}
    for path in (profile / "Osa").rglob("*.xmlgz"):
        parts = path.name.rsplit(".", 4)
        suffix = parts[-2]
        file_operation = parts[-4].removesuffix("_Substrate") if len(parts) >= 4 else ""
        document_type = {"req": "request", "res": "response"}.get(suffix)
        if document_type is None:
            continue
        counts[document_type, "capture_files"] += 1
        root = read_response(path, document_type=document_type)
        if root is None:
            counts[document_type, "unparsed_captures"] += 1
            if file_operation in mail_tags | mail_actions:
                counts[document_type, "unparsed_mail_operation_captures"] += 1
            continue
        counts[document_type, "parsed_documents"] += 1
        scopes = set()
        contexts = set()
        content_scope = ("mail_action" if file_operation in mail_actions
                         else "mail" if file_operation in mail_tags
                         else "calendar" if file_operation in calendar_tags else "other")
        pending = [(root, "other", "")]
        while pending:
            node, scope, parent_name = pending.pop()
            name = tag(node)
            operation = name.removesuffix("_Substrate")
            if operation in calendar_tags:
                scope = "calendar"
            elif operation in mail_actions:
                scope = "mail_action"
            elif operation in mail_tags and scope != "mail_action":
                scope = "mail"
            contexts.add(scope)
            attributes = [(key.rsplit("}", 1)[-1], value) for key, value in node.attrib.items()]
            field_names = (name, *(key for key, _ in attributes))
            if any("categor" in key.casefold() or key.casefold() == "keywords" for key in field_names):
                scopes.add(scope)
            if _has_named_category_property(node, name, attributes, parent_name):
                scopes.add(scope)
                counts[document_type, f"{scope}_named_property_fields"] += 1
            pending.extend(
                (child, content_scope if node is root and scope == "other" and tag(child) == "Content" else scope, name)
                for child in node
            )
        for scope in contexts - {"other"}:
            counts[document_type, f"{scope}_documents"] += 1
        for scope in scopes:
            counts[document_type, scope] += 1
        if "other" in scopes and contexts & {"mail", "mail_action"}:
            counts[document_type, "mail_adjacent_category_documents"] += 1
    return counts
