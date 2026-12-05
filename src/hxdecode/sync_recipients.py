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
    recipient_source: str | None = None
    people_subtype: str | None = None
    person_id_state: str = "unavailable"
    reference_id_state: str = "unavailable"
    mri_state: str = "unavailable"


def _directory_field_state(value):
    return "redacted" if is_diagnostic_token(value) else "visible" if value else "unavailable"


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
                visible_value(entry.get("RecipientSource")), visible_value(entry.get("PeopleSubtype_Substrate")),
                _directory_field_state(entry.get("PersonId", "")),
                _directory_field_state(entry.get("ReferenceId", "")),
                _directory_field_state(entry.get("MRI_Substrate", "")),
            )


def iter_search_person_address_states(profile: Path):
    """Classify typed person address fields in local search suggestions."""
    address_fields = {
        "PeopleSuggestion": "EmailAddress",
        "ModifiedBy_Substrate": "SmtpAddress",
        "Organizer": "SmtpAddress",
    }
    for path in (profile / "Osa").rglob("*.SearchSuggestion.*.res.xmlgz"):
        root = read_response(path)
        if root is None:
            continue
        context = fields(root)
        account = visible_value(context.get("AccountId"))
        if not account or context.get("StatusCode") != "Success":
            continue
        for node in root.iter():
            kind = tag(node)
            field_name = address_fields.get(kind)
            if field_name is None:
                continue
            for child in node:
                if tag(child) == field_name:
                    value = (child.text or "").strip()
                    state = "redacted" if is_diagnostic_token(value) else "visible" if value else "unavailable"
                    yield account, kind, state
