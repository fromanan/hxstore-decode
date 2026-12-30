"""Serialize decoded sync message observations for archive consumers."""

from dataclasses import asdict, fields
from datetime import datetime
import json

from hxdecode.sync_actions import (
    iter_attachment_range_observations, iter_draft_save_actions, iter_folder_read_actions, iter_message_actions,
)
from hxdecode.sync_folders import iter_search_message_observations


def _scalars(record):
    return {
        field.name: value.isoformat() if isinstance(value, datetime) else value
        for field in fields(record) if not field.name.startswith("_")
        for value in (getattr(record, field.name),)
    }


def iter_message_evidence(profile, folders):
    """Yield typed headers, properties, mentions, and acknowledged sync actions."""
    for observation in folders.header_observations():
        attributes = _scalars(observation.metadata)
        attributes["sender_name"] = attributes.pop("from_name")
        attributes["sender_address"] = attributes.pop("from_address")
        data = folders.data_observation(observation)
        visible_at, visible = folders.recipients(observation)
        redacted_at, redacted = folders.recipient_redactions(observation)
        reply_at, reply_state = folders.reply_reference_state(observation.account_id, observation.item_id)
        yield {
            "kind": "sync_header", "account_id": observation.account_id, "item_id": observation.item_id,
            "folder_id": observation.folder_id, "display_at": observation.display_time.isoformat(),
            "observed_at": observation.observed_at, **attributes,
            "data_observed_at": data.observed_at if data else None,
            "data_is_read": data.is_read if data else None,
            "owner_reaction_type_is_redacted": data.owner_reaction_type_is_redacted if data else None,
            "network_message_id": data.network_message_id if data else None,
            "in_reply_to_id": data.in_reply_to_id if data else None,
            "header_reply_reference_state": reply_state,
            "header_reply_reference_observed_at": reply_at,
            "recipients": [asdict(entry) for entry in data.reply_to_recipients] if data else [],
            "redacted_reply_to_count": data.redacted_reply_to_count if data else None,
            "is_partial": data.is_partial if data else None,
            "is_truncated": data.is_truncated if data else None,
            "full_body_hash_key": data.full_body_hash_key if data else None,
            "full_body_is_truncated": data.full_body_is_truncated if data else None,
            "full_body_value_state": data.full_body_value_state if data else None,
            "full_body_fragment_bounds": json.dumps(data.full_body_fragment_bounds) if data else None,
            "visible_recipient_count": len(visible) if visible_at else None,
            "redacted_recipient_counts": json.dumps(dict(redacted)) if redacted_at else None,
        }
        by_address = {}
        for recipient in visible:
            if recipient.address:
                by_address.setdefault(recipient.address.casefold(), []).append(asdict(recipient))
        for address, recipients in sorted(by_address.items()):
            yield {"kind": "sync_reply_recipient", "account_id": observation.account_id,
                   "item_id": observation.item_id, "address": address, "recipients": recipients}
    for row in folders.message_properties():
        yield {"kind": "sync_properties", **_scalars(row)}
    for row in folders.message_mentions():
        yield {"kind": "sync_mention", **_scalars(row)}
    for row in set(iter_search_message_observations(profile)):
        yield {"kind": "sync_search", **asdict(row)}
    for row in iter_message_actions(profile, sync_folders=folders):
        yield {"kind": "sync_message_action", **asdict(row)}
    for row in iter_folder_read_actions(profile):
        yield {"kind": "sync_folder_read", **asdict(row)}
    for row in iter_draft_save_actions(profile):
        yield {"kind": "sync_draft_save", **asdict(row)}


def iter_attachment_evidence(profile, folders):
    """Yield exact sync attachment descriptors and acknowledged response ranges."""
    for row in folders.attachment_observations():
        yield {"kind": "sync_attachment", **asdict(row)}
    for row in set(iter_attachment_range_observations(profile)):
        yield {"kind": "sync_attachment_range", **asdict(row)}
