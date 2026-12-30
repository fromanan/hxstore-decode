from types import SimpleNamespace

from hxdecode.recipient_token_export import iter_token_recipient_evidence, select_slot_recipient_evidence
from hxdecode.sync_folders import ObservedRecipient


def test_exports_only_addresses_corroborated_by_independent_items():
    observations = [
        SimpleNamespace(account_id=account, item_id=item)
        for account, item in [("a", "first"), ("a", "second"), ("a", "target"), ("b", "other-account")]
    ]

    class Folders:
        def data_observation(self, observation):
            if observation.item_id in ("target", "other-account"):
                return SimpleNamespace(redacted_reply_to_count=1, reply_to_recipients=())
            if observation.item_id == "second":
                return SimpleNamespace(redacted_reply_to_count=1,
                                       reply_to_recipients=(ObservedRecipient("reply_to", "", address),))
            return None

        def reply_to_tokens(self, account, item):
            return ("opaque-token",)

        def header_observations(self):
            return observations

        def recipients(self, observation):
            return None, ()

        def recipient_redactions(self, observation):
            return "now", (("cc", 1),)

        def recipient_tokens(self, account, item):
            return (("cc", "opaque-token"),)

    address = "fixture@example.test"
    first, second = [
        SimpleNamespace(account_id="a", item_id=item,
                        recipients=(ObservedRecipient("recipient", "", address),))
        for item in ("first", "second")
    ]
    assert list(iter_token_recipient_evidence(Folders(), [first, first])) == []
    recovered = list(iter_token_recipient_evidence(Folders(), [first, second]))
    assert {row["item_id"] for row in recovered} == {"first", "second", "target"}
    assert [row["item_id"] for row in recovered if row["recipients"][0]["kind"] == "reply_to"] == ["target"]
    assert all(row["recipients"][0]["address"] == address for row in recovered)
    assert all("opaque-token" not in str(row) for row in recovered)

def test_rich_slots_do_not_override_blob_evidence_or_conflicting_slots():
    def witness(item, address):
        return SimpleNamespace(account_id="a", item_id=item,
                               recipients=(ObservedRecipient("to", "", address),))

    first = witness("slot", "one@example.test")
    second = witness("slot", "two@example.test")
    existing = witness("blob", "one@example.test")
    assert list(select_slot_recipient_evidence([first, first, existing], [existing])) == [first]
    assert list(select_slot_recipient_evidence([first, second], [])) == []


def test_complete_typed_role_can_corroborate_reply_to_with_other_roles_missing():
    observations = [SimpleNamespace(account_id="a", item_id=item) for item in ("first", "second", "target")]

    class Folders:
        def header_observations(self):
            return observations

        def recipients(self, observation):
            return None, ()

        def recipient_redactions(self, observation):
            return "now", (("to", 1), ("cc", 1))

        def recipient_tokens(self, account, item):
            return (("to", "to-token"), ("cc", "cc-token"))

        def data_observation(self, observation):
            return SimpleNamespace(redacted_reply_to_count=1, reply_to_recipients=()) if observation.item_id == "target" else None

        def reply_to_tokens(self, account, item):
            return ("to-token",)

    address = "fixture@example.test"
    witnesses = [
        SimpleNamespace(account_id="a", item_id=item, recipients=(ObservedRecipient("to", "", address),))
        for item in ("first", "second")
    ]
    results = list(iter_token_recipient_evidence(Folders(), witnesses))
    assert [row["address"] for row in results if row["recipients"][0]["kind"] == "reply_to"] == [address]
