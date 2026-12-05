"""Read recipient directory observations from local Outlook sync responses."""

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .sync_folders import boolean, fields, is_diagnostic_token, read_response, tag, utc_time, visible_value


@dataclass(frozen=True, slots=True)
class DirectoryRecipient:
    account_id: str
    observed_at: datetime
    recipient_type: str | None
    external: bool | None
    address: str | None = field(repr=False)
    address_token: str | None = field(repr=False)


def iter_directory_recipients(profile: Path):
    """Preserve explicit address fields and account-scoped redaction tokens."""
    for path in (profile / "Osa").rglob("*.SyncRecipients.*.res.xmlgz"):
        root = read_response(path)
        if root is None:
            continue
        context = fields(root)
        account = visible_value(context.get("AccountId"))
        observed = utc_time(context.get("LogTime", ""))
        if not account or observed is None or context.get("StatusCode") != "Success":
            continue
        containers = [node for node in root if tag(node) == "SyncRecipients"]
        if len(containers) != 1:
            continue
        for node in containers[0]:
            if tag(node) != "Recipients":
                continue
            entry = fields(node)
            addresses = [(child.text or "").strip() for child in node if tag(child) == "EmailAddress"]
            value = addresses[0] if len(addresses) == 1 else ""
            yield DirectoryRecipient(
                account, observed, visible_value(entry.get("EmailAddressType")),
                boolean(entry.get("IsExternal")), visible_value(value),
                value if is_diagnostic_token(value) else None,
            )
