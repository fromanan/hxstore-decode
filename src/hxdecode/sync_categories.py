"""Read account-scoped category definitions observed in Outlook sync logs."""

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
