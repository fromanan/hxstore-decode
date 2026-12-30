"""Resolve redacted recipients for archive consumers without exporting tokens."""

from collections import Counter, defaultdict

from hxdecode.sync_folders import resolve_recipient_token_sets


def iter_token_recipient_evidence(folders, blob_evidence):
    """Use agreeing rich recipient lists and at least two witness items per token."""
    by_item = defaultdict(set)
    for evidence in blob_evidence:
        entries = frozenset((r.kind, r.address.casefold()) for r in evidence.recipients if r.address)
        by_item[evidence.account_id, evidence.item_id].add(entries)

    witnesses = []
    pending = []
    observations = tuple(folders.header_observations())
    for observation in observations:
        account, item = observation.account_id, observation.item_id
        _, visible = folders.recipients(observation)
        _, redactions = folders.recipient_redactions(observation)
        tokens = folders.recipient_tokens(account, item)
        if visible or not tokens or Counter(role for role, _ in tokens) != dict(redactions):
            continue
        if len({token for _, token in tokens}) != len(tokens):
            continue
        sets = by_item[account, item]
        if len(sets) > 1:
            continue
        direct = next(iter(sets), frozenset())
        addresses = frozenset(address for _, address in direct)
        if len(addresses) == len(direct) == len(tokens):
            witnesses.extend((account, item, token, addresses) for _, token in tokens)
        for role in ("to", "cc", "bcc"):
            role_tokens = {token for kind, token in tokens if kind == role}
            role_addresses = frozenset(address for kind, address in direct if kind == role)
            if role_tokens and len(role_tokens) == len(role_addresses):
                witnesses.extend((account, item, token, role_addresses) for token in role_tokens)
        pending.append((account, item, tokens, direct, addresses))

    verified = resolve_recipient_token_sets(witnesses)
    for account, item, tokens, direct, addresses in pending:
        matched = [(role, verified[account, token]) for role, token in tokens if (account, token) in verified]
        recovered = {address for _, address in matched}
        if not recovered or len(recovered) != len(matched) or not addresses <= recovered:
            continue
        if recovered == addresses and (len(recovered) != len(tokens) or set(matched) == direct):
            continue
        if any((role, address) not in matched for role, address in direct if role != "recipient"):
            continue
        for role, address in sorted(matched):
            yield {
                "kind": "sync_reply_recipient", "account_id": account, "item_id": item,
                "address": address, "recipient_evidence": "corroborated_token",
                "recipients": [{"kind": role, "name": "", "address": address}],
            }

    for observation in observations:
        account, item = observation.account_id, observation.item_id
        data = folders.data_observation(observation)
        if not data or not data.redacted_reply_to_count:
            continue
        tokens = folders.reply_to_tokens(account, item)
        if len(tokens) != data.redacted_reply_to_count or len(set(tokens)) != len(tokens):
            continue
        visible = {entry.address.casefold() for entry in data.reply_to_recipients if entry.address}
        matched = [verified[account, token] for token in tokens if (account, token) in verified]
        if len(set(matched)) != len(matched) or visible.intersection(matched):
            continue
        for address in sorted(matched):
            yield {
                "kind": "sync_reply_recipient", "account_id": account, "item_id": item,
                "address": address, "recipient_evidence": "corroborated_token",
                "recipients": [{"kind": "reply_to", "name": "", "address": address}],
            }


def select_slot_recipient_evidence(slots, blobs):
    """Choose one stable slot recipient set for items without blob evidence."""
    blob_items = {(entry.account_id, entry.item_id) for entry in blobs}
    candidates = defaultdict(dict)
    for entry in slots:
        key = entry.account_id, entry.item_id
        if key in blob_items:
            continue
        identity = frozenset((r.kind, r.address.casefold()) for r in entry.recipients)
        candidates[key].setdefault(identity, entry)
    for evidence in candidates.values():
        if len(evidence) == 1:
            yield next(iter(evidence.values()))
