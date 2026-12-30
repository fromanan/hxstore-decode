from datetime import datetime, timezone
import gzip
from xml.sax.saxutils import escape

from hxdecode.sync_folders import SyncFolderIndex


def write_log(root, op, sequence, content, time="2026-10-02T03:04:05Z"):
    (root / "Osa").mkdir(exist_ok=True)
    path = root / "Osa" / f"sync.{op}.{sequence}.res.xmlgz"
    with gzip.open(path, "wt") as out:
        out.write(f"<response><AccountId>account</AccountId><LogTime>{time}</LogTime>{content}</response>")


def folder():
    return "<View><ImmId>folder-1</ImmId><DisplayName>Inbox</DisplayName></View>"


def message(item, view="folder-1", display="2026-10-01T03:04:05.000Z"):
    mid = escape("<fixture@example.test>")
    return (
        f"<MessageHeader><ImmId>{item}</ImmId><InternetMessageId>{mid}</InternetMessageId>"
        f"<ViewId><ImmId>{view}</ImmId></ViewId><DisplayTime>{display}</DisplayTime></MessageHeader>"
    )


def test_folder_requires_unique_item_and_exact_display_timestamp(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    write_log(tmp_path, "GetMessage", 2, message("item-1"))
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    mid = ["<fixture@example.test>"]
    index = SyncFolderIndex(tmp_path)
    assert index.resolve(mid, when).folder_name == "Inbox"
    assert index.resolve(mid, when.replace(hour=4)) is None
    assert index.resolve(mid + ["<ambiguous@example.test>"], when) is None
    write_log(tmp_path, "GetMessageHeaderById", 3, message("item-2", "unknown-folder"))
    assert SyncFolderIndex(tmp_path).resolve(mid, when) is None


def test_newer_unresolved_folder_does_not_reuse_old_folder(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    write_log(tmp_path, "GetMessage", 2, message("item-1"))
    write_log(tmp_path, "GetMessage", 3, message("item-1", "unknown-folder"), "2026-10-03T03:04:05Z")
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    assert SyncFolderIndex(tmp_path).resolve(["<fixture@example.test>"], when) is None


def test_metadata_and_recipients_require_same_remote_item(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    header = message("item-1").replace(
        "</MessageHeader>",
        "<SentTime>2026-10-01T03:04:05.000Z</SentTime><HasAttachment>1</HasAttachment>"
        "<IsPinned>0</IsPinned><Importance>Normal (0)</Importance></MessageHeader>",
    )
    recipients = "<To><DisplayName>Fixture User</DisplayName><EmailAddress>fixture@example.test</EmailAddress></To>"
    write_log(tmp_path, "GetMessage", 2, f"<FlattenedMessage>{header}<MessageData><ImmId>item-2</ImmId>{recipients}</MessageData></FlattenedMessage>")
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    mid = ["<fixture@example.test>"]
    index = SyncFolderIndex(tmp_path)
    matched = index.resolve(mid, when)
    assert matched.metadata.sent_at == when
    assert matched.metadata.has_attachment is True
    assert matched.metadata.pinned is False
    assert index.recipients(matched) == (None, ())

    write_log(tmp_path, "GetMessage", 3, f"<FlattenedMessage>{header}<MessageData><ImmId>item-1</ImmId>{recipients}</MessageData></FlattenedMessage>")
    index = SyncFolderIndex(tmp_path)
    _, values = index.recipients(index.resolve(mid, when))
    assert [(v.kind, v.address) for v in values] == [("to", "fixture@example.test")]


def test_tick_times_and_body_flags_from_matching_message_data(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    ticks = ((when - datetime(1, 1, 1, tzinfo=timezone.utc)).days * 86400 + 3 * 3600 + 4 * 60 + 5) * 10_000_000
    header = message("item-1").replace(
        "</MessageHeader>", f"<ReceivedOrRenewTime>{ticks}</ReceivedOrRenewTime></MessageHeader>"
    )
    def data(item, flags, received=ticks):
        return (f"<FlattenedMessage>{header}<MessageData><ImmId>{item}</ImmId>"
                f"<ReceivedTime>{received}</ReceivedTime>{flags}</MessageData></FlattenedMessage>")

    flags = "<Read>0</Read><IsPartial>1</IsPartial><IsTruncated>0</IsTruncated>"
    write_log(tmp_path, "GetMessage", 2, data("other-item", flags))
    index = SyncFolderIndex(tmp_path)
    mid = ["<fixture@example.test>"]
    matched = index.resolve(mid, when)
    assert matched.metadata.received_at == when
    assert index.data_observation(matched) is None
    write_log(tmp_path, "GetMessage", 3, data("item-1", flags))
    index = SyncFolderIndex(tmp_path)
    status = index.data_observation(index.resolve(mid, when))
    assert status.received_at == when
    assert (status.is_read, status.is_partial, status.is_truncated) == (False, True, False)


def test_diagnostic_tokens_are_not_folder_labels_or_recipients(tmp_path):
    write_log(tmp_path, "GetFolder", 1,
              "<View><ImmId>folder-1</ImmId><DisplayName>pii:123ABC</DisplayName><Type>Inbox (1)</Type></View>")
    data = (
        "<MessageData><ImmId>item-1</ImmId>"
        "<To><EmailAddress>pii:abc123 (EX)</EmailAddress></To>"
        "<Cc><DisplayName>pii:def456</DisplayName><EmailAddress>valid@example.test</EmailAddress></Cc>"
        "</MessageData>"
    )
    write_log(tmp_path, "GetMessage", 2, f"<FlattenedMessage>{message('item-1')}{data}</FlattenedMessage>")
    index = SyncFolderIndex(tmp_path)
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    mid = ["<fixture@example.test>"]
    observed = index.resolve(mid, when)
    assert observed.folder_name == "Inbox"
    _, recipients = index.recipients(observed)
    assert [(r.kind, r.name, r.address) for r in recipients] == [("cc", "", "valid@example.test")]
    assert index.recipient_tokens("account", "item-1") == (("to", "pii:abc123 (EX)"),)
    assert index.recipient_redactions(observed) == ("2026-10-02T03:04:05Z", (("to", 1),))

    write_log(tmp_path, "GetFolder", 3,
              "<View><ImmId>folder-1</ImmId><DisplayName>pii:123ABC</DisplayName><Type>NotSpecial (0)</Type></View>",
              "2026-10-03T03:04:05Z")
    index = SyncFolderIndex(tmp_path)
    observed = index.resolve(mid, when)
    assert observed and observed.folder_id == "folder-1" and observed.folder_name is None


def test_observed_header_ids_and_reply_flags_preserve_provenance(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    header = message("item-1").replace(
        "</MessageHeader>",
        "<ImmConversationId>conversation-fixture</ImmConversationId>"
        "<ImmThreadId>pii:abc123</ImmThreadId><IsRepliedMail>1</IsRepliedMail>"
        "<IsForwardedMail>0</IsForwardedMail>"
        "<InReplyTo_Substrate>pii:opaque-parent</InReplyTo_Substrate></MessageHeader>",
    )
    data = (
        "<MessageData><ImmId>item-1</ImmId><NetworkMessageId_Substrate>"
        "6fd3ddb5-ef30-444a-9d81-030da0c24b13</NetworkMessageId_Substrate></MessageData>"
    )
    write_log(tmp_path, "GetMessage", 2, f"<FlattenedMessage>{header}{data}</FlattenedMessage>")
    index = SyncFolderIndex(tmp_path)
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    matched = index.resolve(["<fixture@example.test>"], when)
    assert matched.metadata.internet_message_id == "<fixture@example.test>"
    assert matched.metadata.conversation_id == "conversation-fixture"
    assert matched.metadata.thread_id is None
    assert matched.metadata.replied is True and matched.metadata.forwarded is False
    assert index.reply_reference_state("account", "item-1")[1] == "redacted"
    assert index.reply_reference_state("account", "unknown") == (None, None)
    assert index.data_observation(matched).network_message_id == "6fd3ddb5-ef30-444a-9d81-030da0c24b13"


def test_folder_catalog_preserves_parent_and_drops_conflicting_evidence(tmp_path):
    def folder_view(parent, label):
        return (
            "<View><ImmId>folder-1</ImmId>"
            f"<ImmParentId>{parent}</ImmParentId><DisplayName>{label}</DisplayName>"
            "<Type>NotSpecial (0)</Type></View>"
        )
    write_log(tmp_path, "GetFolder", 1, folder_view("parent-1", "pii:123"))
    entry, = SyncFolderIndex(tmp_path).folder_catalog()
    assert (entry.account_id, entry.folder_id, entry.parent_id, entry.name) == (
        "account", "folder-1", "parent-1", None,
    )
    write_log(tmp_path, "GetFolder", 2, folder_view("parent-2", "pii:123"))
    entry, = SyncFolderIndex(tmp_path).folder_catalog()
    assert entry.parent_id is None
    write_log(tmp_path, "GetFolder", 3, folder_view("parent-3", "Known"),
              "2026-10-03T03:04:05Z")
    entry, = SyncFolderIndex(tmp_path).folder_catalog()
    assert entry.parent_id == "parent-3" and entry.name == "Known"


def test_folder_catalog_retains_navigation_and_counts_without_interpreting_sort_tokens(tmp_path):
    view = (
        "<View><ImmId>folder-1</ImmId><Navigable>1</Navigable>"
        "<TotalCount>23</TotalCount><SortPosition_Substrate>opaque-sort-token</SortPosition_Substrate></View>"
    )
    write_log(tmp_path, "GetFolder", 1, view)
    entry, = SyncFolderIndex(tmp_path).folder_catalog()
    assert (entry.navigable, entry.total_count, entry.sort_position) == (True, 23, "opaque-sort-token")


def test_folder_catalog_retains_response_order_and_marks_same_time_conflicts(tmp_path):
    a = "<View><ImmId>folder-a</ImmId><DisplayName>Alpha</DisplayName></View>"
    b = "<View><ImmId>folder-b</ImmId><DisplayName>Beta</DisplayName></View>"
    write_log(tmp_path, "GetFolder", 1, b + a)
    entries = {entry.folder_id: entry for entry in SyncFolderIndex(tmp_path).folder_catalog()}
    assert (entries["folder-b"].response_position, entries["folder-a"].response_position) == (0, 1)
    write_log(tmp_path, "GetFolder", 2, a + b)
    assert all(entry.response_position is None for entry in SyncFolderIndex(tmp_path).folder_catalog())


def test_header_from_exposes_only_visible_values(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    from_fields = "<From><DisplayName>pii:abc123</DisplayName><EmailAddress>sender@example.test</EmailAddress></From>"
    header = message("item-1").replace("</MessageHeader>", from_fields + "</MessageHeader>")
    write_log(tmp_path, "GetMessage", 1, header)
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    observed = SyncFolderIndex(tmp_path).resolve(["<fixture@example.test>"], when)
    assert observed.metadata.from_address == "sender@example.test"
    assert observed.metadata.from_name is None


def test_category_list_uses_latest_snapshot_and_omits_redacted_names(tmp_path):
    from hxdecode.sync_categories import iter_sync_categories

    write_log(tmp_path, "GetCategoryList", 1,
              "<StatusCode>Ok</StatusCode><Content><Category><Id>1</Id><Name>Old</Name></Category></Content>")
    write_log(tmp_path, "GetCategoryList", 2,
              "<StatusCode>Ok</StatusCode><Content><Category><Id>2</Id><Name>pii:abc123</Name>"
              "<Color>Blue</Color><Tag>0</Tag></Category></Content>", "2026-10-03T03:04:05Z")
    [category] = iter_sync_categories(tmp_path)
    assert category.category_id == "2" and category.name is None and category.name_is_redacted
    assert (category.color, category.category_tag) == ("Blue", "0")


def test_message_actions_require_unique_success_response_for_same_request(tmp_path):
    from hxdecode.sync_actions import iter_message_actions

    def request(guid, sequence):
        with gzip.open(tmp_path / "Osa" / f"sync.FlagMessage.{sequence}.req.xmlgz", "wt") as out:
            out.write(f"<request><AccountId>account</AccountId><RequestGuid>{guid}</RequestGuid>"
                      "<FlagMessage><ImmId>item-1</ImmId><ImmId>pii:abc123</ImmId>"
                      "<Value>1</Value></FlagMessage></request>")

    write_log(tmp_path, "FlagMessage", 1, "<RequestGuid>guid-1</RequestGuid><StatusCode>Success</StatusCode><FlagMessage/>")
    write_log(tmp_path, "FlagMessage", 2, "<RequestGuid>guid-2</RequestGuid><StatusCode>Failure</StatusCode><FlagMessage/>")
    request("guid-1", 3)
    request("guid-2", 4)
    request("no-response", 5)
    [action] = iter_message_actions(tmp_path)
    assert (action.item_id, action.operation, action.value) == ("item-1", "FlagMessage", True)
    write_log(tmp_path, "FlagMessage", 6, "<RequestGuid>guid-1</RequestGuid><StatusCode>Success</StatusCode><FlagMessage/>")
    assert not list(iter_message_actions(tmp_path))


def test_acknowledged_move_preserves_only_same_mailbox_destination(tmp_path):
    from hxdecode.sync_actions import iter_message_actions

    for cross_mailbox in (0, 1):
        guid = f"guid-{cross_mailbox}"
        write_log(tmp_path, "MoveMessage", cross_mailbox,
                  f"<RequestGuid>{guid}</RequestGuid><StatusCode>Success</StatusCode><MoveMessage/>")
        with gzip.open(tmp_path / "Osa" / f"sync.MoveMessage.{cross_mailbox}.req.xmlgz", "wt") as out:
            out.write(f"<request><AccountId>account</AccountId><RequestGuid>{guid}</RequestGuid>"
                      "<MoveMessage><ImmId>item-1</ImmId><ToView><ImmId>folder-1</ImmId></ToView>"
                      f"<IsCrossMailboxMove_Substrate>{cross_mailbox}</IsCrossMailboxMove_Substrate>"
                      "</MoveMessage></request>")
    [action] = iter_message_actions(tmp_path)
    assert (action.operation, action.item_id, action.destination_folder_id) == ("MoveMessage", "item-1", "folder-1")


def test_explicit_reply_parent_requires_matching_message_data(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    parent = "<InReplyToId><Id>parent-item</Id><Type>0</Type></InReplyToId>"
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    for sequence, data_id in enumerate(("different-item", "item-1"), 2):
        data = f"<MessageData><ImmId>{data_id}</ImmId>{parent}</MessageData>"
        write_log(tmp_path, "GetMessage", sequence, f"<FlattenedMessage>{message('item-1')}{data}</FlattenedMessage>")
        index = SyncFolderIndex(tmp_path)
        observation = index.resolve(["<fixture@example.test>"], when)
        result = index.data_observation(observation)
        if data_id == "item-1":
            assert result.in_reply_to_id == "parent-item"
        else:
            assert result is None


def test_header_flags_distinguish_false_values_from_omitted_fields(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    state = ("<UnReadCount>1</UnReadCount><Flagged>0</Flagged><HasDraft>1</HasDraft>"
             "<IsReadReceiptRequested>1</IsReadReceiptRequested>")
    header = message("item-1").replace("</MessageHeader>", state + "</MessageHeader>")
    write_log(tmp_path, "GetMessageHeaderById", 2, header)
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    metadata = SyncFolderIndex(tmp_path).resolve(["<fixture@example.test>"], when).metadata
    assert metadata.unread_count == 1
    assert metadata.flagged is False and metadata.has_draft is True
    assert metadata.read_receipt_requested is True and metadata.read_receipt_pending is None


def test_attachment_metadata_requires_item_match_and_drops_diagnostic_tokens(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    attachments = (
        "<Attachment><ImmId>file-1</ImmId><Name>pii:abc123</Name><Type>pii:def456</Type>"
        "<Size>4096</Size><Inline>0</Inline></Attachment>"
        "<Attachment><ImmId>file-2</ImmId><ImmMessageId>other-item</ImmMessageId></Attachment>"
    )
    data = f"<MessageData><ImmId>item-1</ImmId>{attachments}</MessageData>"
    write_log(tmp_path, "GetMessage", 2, f"<FlattenedMessage>{message('item-1')}{data}</FlattenedMessage>")
    [attachment] = SyncFolderIndex(tmp_path).attachment_observations()
    assert (attachment.item_id, attachment.attachment_id, attachment.size_bytes) == ("item-1", "file-1", 4096)
    assert attachment.name is None and attachment.name_is_redacted
    assert attachment.media_type is None and attachment.inline is False


def test_meeting_reference_uses_successful_matching_sync_header(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    content = ("<MeetingHeader><CalendarItemReferenceId>calendar-event</CalendarItemReferenceId></MeetingHeader>")
    header = message("item-1").replace("</MessageHeader>", content + "</MessageHeader>")
    write_log(tmp_path, "GetMessage", 2, "<StatusCode>Success</StatusCode>" + header)
    index = SyncFolderIndex(tmp_path)
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    observation = index.resolve(["<fixture@example.test>"], when)
    assert index.meeting_reference(observation) == "calendar-event"


def test_identity_fallback_needs_both_times_and_agreement_with_display(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    stamp = "<SentTime>2026-10-01T03:04:00Z</SentTime><ReceivedOrRenewTime>2026-10-01T03:04:05Z</ReceivedOrRenewTime>"
    header = message("item-1").replace("</MessageHeader>", stamp + "</MessageHeader>")
    write_log(tmp_path, "GetMessage", 2, header)
    index = SyncFolderIndex(tmp_path)
    display = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    sent = display.replace(second=0)
    ids = ["<fixture@example.test>", "<unrelated@example.test>"]
    assert index.resolve(ids, display) is None
    assert index.resolve_with_message_times(ids, sent, display, display).item_id == "item-1"
    assert index.resolve_with_message_times(ids, sent, display).item_id == "item-1"
    assert index.resolve_with_message_times(ids, sent, display, sent) is None
    assert index.resolve_with_message_times(ids, sent, sent) is None
    assert index.resolve_with_message_times(ids, sent, None) is None

    conflicting = header.replace("item-1", "item-2")
    write_log(tmp_path, "GetMessage", 3, conflicting)
    assert SyncFolderIndex(tmp_path).resolve_with_message_times(ids, sent, display, display) is None


def test_exact_recipient_token_sets_require_unique_agreement_across_items():
    from hxdecode.sync_folders import resolve_recipient_token_sets

    first, second, third = ("first@example.test", "second@example.test", "third@example.test")
    observations = [
        ("account", "item-1", "token", {first, second}),
        ("account", "item-2", "token", {first, third}),
        ("other", "item-1", "token", {second, third}),
        ("other", "item-1", "token", {third}),
        ("account", "item-1", "conflict", {first}),
        ("account", "item-2", "conflict", {second}),
    ]
    assert resolve_recipient_token_sets(observations) == {("account", "token"): first}


def test_recipient_token_elimination_requires_shared_complete_lists():
    from hxdecode.sync_folders import resolve_recipient_token_sets

    first, second = ("first@example.test", "second@example.test")
    observations = [
        ("account", item, token, {first, second})
        for item in ("item-1", "item-2")
        for token in ("known", "unknown")
    ]
    observations.append(("account", "item-3", "known", {first}))
    assert resolve_recipient_token_sets(observations) == {
        ("account", "known"): first,
        ("account", "unknown"): second,
    }



def test_sync_sender_flag_requires_an_explicit_value(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    header = message("item-1").replace("</MessageHeader>", "<From><IsMe>1</IsMe></From></MessageHeader>")
    write_log(tmp_path, "GetMessage", 2, header)
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    observed = SyncFolderIndex(tmp_path).resolve(["<fixture@example.test>"], when)
    assert observed.metadata.sender_is_me is True
    assert observed.metadata.from_address is None



def test_sync_envelope_preserves_only_supported_fields(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    header = message("item-1").replace(
        "</MessageHeader>",
        "<Size>1234</Size><FocusedClassification>Other (1)</FocusedClassification>"
        "<IsExternalSender_Substrate>1</IsExternalSender_Substrate>"
        "<IsOpaqueSignedOrEncrypted>0</IsOpaqueSignedOrEncrypted></MessageHeader>",
    )
    write_log(tmp_path, "GetMessage", 2, header)
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    metadata = SyncFolderIndex(tmp_path).resolve(["<fixture@example.test>"], when).metadata
    assert metadata.reported_size_bytes == 1234
    assert metadata.focused_classification == "Other"
    assert metadata.external_sender is True
    assert metadata.opaque_signed_or_encrypted is False



def test_reads_explicit_follow_up_details_from_sync_header(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    header = message("item-1").replace(
        "</MessageHeader>",
        "<Flag_Substrate><FlagStatus_Substrate>Complete (1)</FlagStatus_Substrate>"
        "<CompleteDate_Substrate>2026-10-02T04:00:00Z</CompleteDate_Substrate>"
        "<ReminderIsSet_Substrate>0</ReminderIsSet_Substrate>"
        "</Flag_Substrate></MessageHeader>",
    )
    write_log(tmp_path, "GetMessage", 2, header)
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    metadata = SyncFolderIndex(tmp_path).resolve(["<fixture@example.test>"], when).metadata
    assert metadata.follow_up_status == "Complete"
    assert metadata.follow_up_completed_at == datetime(2026, 10, 2, 4, tzinfo=timezone.utc)
    assert metadata.reminder_is_set is False
    assert metadata.reminder_due_at is None



def test_reply_to_is_separate_from_to_and_preserves_redaction_counts(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    data = (
        "<MessageData><ImmId>item-1</ImmId>"
        "<ReplyTo><EmailAddress>reply@example.test</EmailAddress></ReplyTo>"
        "<ReplyTo><EmailAddress>pii:abc123</EmailAddress></ReplyTo>"
        "</MessageData>"
    )
    write_log(tmp_path, "GetMessage", 2, f"<FlattenedMessage>{message('item-1')}{data}</FlattenedMessage>")
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    index = SyncFolderIndex(tmp_path)
    match = index.resolve(["<fixture@example.test>"], when)
    state = index.data_observation(match)
    assert [(entry.kind, entry.address) for entry in state.reply_to_recipients] == [
        ("reply_to", "reply@example.test"),
    ]
    assert state.redacted_reply_to_count == 1
    assert index.reply_to_tokens("account", "item-1") == ("pii:abc123",)
    assert index.recipients(match) == (None, ())



def test_reply_to_history_counts_earlier_visible_and_later_redacted_data(tmp_path):
    for number, address in enumerate(("reply@example.test", "pii:fixture", ""), 1):
        element = f"<ReplyTo><EmailAddress>{address}</EmailAddress></ReplyTo>" if address else ""
        data = f"<MessageData><ImmId>item-1</ImmId>{element}</MessageData>"
        write_log(tmp_path, "GetMessage", number,
                  f"<FlattenedMessage>{message('item-1')}{data}</FlattenedMessage>",
                  f"2026-10-0{number}T03:04:05Z")
    index = SyncFolderIndex(tmp_path)
    assert list(index.reply_to_history_coverage()) == [("account", "item-1", 3, 1, 1, 1)]


def test_reaction_requires_acknowledged_typed_request(tmp_path):
    from hxdecode.sync_actions import iter_message_actions

    write_log(tmp_path, "UpdateReaction", 1,
              "<RequestGuid>fixture-guid</RequestGuid><StatusCode>Success</StatusCode><UpdateReaction_Substrate/>")
    request = tmp_path / "Osa" / "sync.UpdateReaction.1.req.xmlgz"
    with gzip.open(request, "wt") as stream:
        stream.write(
            "<request><AccountId>account</AccountId><RequestGuid>fixture-guid</RequestGuid>"
            "<UpdateReaction_Substrate><ImmId>item-1</ImmId>"
            "<OwnerReactionType_Substrate>pii:fixture</OwnerReactionType_Substrate>"
            "</UpdateReaction_Substrate></request>"
        )
    [action] = iter_message_actions(tmp_path)
    assert (action.operation, action.item_id) == ("UpdateReaction", "item-1")
    assert "pii:fixture" not in repr(action)
    write_log(tmp_path, "UpdateReaction", 1,
              "<RequestGuid>fixture-guid</RequestGuid><StatusCode>Failed</StatusCode><UpdateReaction_Substrate/>")
    assert not list(iter_message_actions(tmp_path))



def test_hard_delete_requires_matching_success_response(tmp_path):
    from hxdecode.sync_actions import iter_message_actions

    path = tmp_path / "Osa" / "sync.DeleteMessage.1.req.xmlgz"
    for subtype in ("Unknown (1)", "HardDelete (0)"):
        write_log(tmp_path, "DeleteMessage", 1,
                  "<RequestGuid>guid</RequestGuid><StatusCode>Success</StatusCode><DeleteMessage/>")
        with gzip.open(path, "wt") as stream:
            stream.write(
                "<request><AccountId>account</AccountId><RequestGuid>guid</RequestGuid>"
                f"<DeleteMessage><ImmId>item-1</ImmId><DeleteType>{subtype}</DeleteType></DeleteMessage></request>"
            )
        actions = list(iter_message_actions(tmp_path))
        assert [a.item_id for a in actions] == (["item-1"] if subtype == "HardDelete (0)" else [])
    write_log(tmp_path, "DeleteMessage", 1,
              "<RequestGuid>guid</RequestGuid><StatusCode>Failed</StatusCode><DeleteMessage/>")
    assert not list(iter_message_actions(tmp_path))



def test_folder_read_action_requires_matching_acknowledgment(tmp_path):
    from hxdecode.sync_actions import iter_folder_read_actions, iter_message_actions

    operation = "MarkFolderRead"
    write_log(tmp_path, operation, 1,
              "<RequestGuid>guid</RequestGuid><StatusCode>Success</StatusCode><MarkFolderRead/>")
    path = tmp_path / "Osa" / f"sync.{operation}.1.req.xmlgz"
    with gzip.open(path, "wt") as stream:
        stream.write(
            "<request><AccountId>account</AccountId><RequestGuid>guid</RequestGuid>"
            "<MarkFolderRead><FolderId>folder-1</FolderId><IsRead>1</IsRead></MarkFolderRead></request>"
        )
    [action] = iter_folder_read_actions(tmp_path)
    assert (action.folder_id, action.is_read) == ("folder-1", True)
    assert not list(iter_message_actions(tmp_path))
    write_log(tmp_path, operation, 1,
              "<RequestGuid>different-guid</RequestGuid><StatusCode>Success</StatusCode><MarkFolderRead/>")
    assert not list(iter_folder_read_actions(tmp_path))



def test_draft_save_uses_the_acknowledged_id_and_explicit_reference(tmp_path):
    from hxdecode.sync_actions import iter_draft_save_actions

    def response(message_id):
        write_log(tmp_path, "SaveDraft", 1,
                  "<RequestGuid>guid</RequestGuid><StatusCode>Success</StatusCode>"
                  f"<SaveDraft><ImmMessageDraftId>draft</ImmMessageDraftId><ImmMessageId>{message_id}</ImmMessageId>"
                  "<ImmConversationId>conversation</ImmConversationId></SaveDraft>")

    response("draft")
    path = tmp_path / "Osa" / "sync.SaveDraft.1.req.xmlgz"
    with gzip.open(path, "wt") as stream:
        stream.write(
            "<request><AccountId>account</AccountId><RequestGuid>guid</RequestGuid>"
            "<SaveDraft><ImmReferenceMessageId>parent</ImmReferenceMessageId>"
            "<DraftType>Reply (1)</DraftType><MessageDraft>private fixture</MessageDraft></SaveDraft></request>"
        )
    [action] = iter_draft_save_actions(tmp_path)
    assert (action.draft_item_id, action.reference_item_id, action.conversation_id) == (
        "draft", "parent", "conversation",
    )
    assert "private fixture" not in repr(action)
    response("different")
    assert not list(iter_draft_save_actions(tmp_path))



def test_folder_unread_count_accepts_zero_and_withholds_tied_conflicts(tmp_path):
    observed_folder = folder().replace("</View>", "<TotalCount>7</TotalCount><UnreadCount>0</UnreadCount></View>")
    write_log(tmp_path, "GetFolder", 1, observed_folder)
    [entry] = SyncFolderIndex(tmp_path).folder_catalog()
    assert (entry.total_count, entry.unread_count) == (7, 0)
    write_log(tmp_path, "GetFolder", 2, observed_folder.replace("UnreadCount>0", "UnreadCount>1"))
    [entry] = SyncFolderIndex(tmp_path).folder_catalog()
    assert (entry.total_count, entry.unread_count) == (7, None)


def test_mailbox_guid_requires_successful_unambiguous_initialization(tmp_path):
    from hxdecode.sync_folders import iter_sync_mailbox_guids

    guid = "01234567-89AB-CDEF-0123-456789ABCDEF"
    init = f"<Initialize><MailboxGuid>{{{guid}}}</MailboxGuid></Initialize>"
    write_log(tmp_path, "Initialize", 1, "<StatusCode>Failure</StatusCode>" + init)
    assert list(iter_sync_mailbox_guids(tmp_path)) == []
    write_log(tmp_path, "Initialize", 2, "<StatusCode>Success</StatusCode>" + init)
    assert list(iter_sync_mailbox_guids(tmp_path)) == [(guid.lower(), "account")]
    path = tmp_path / "Osa" / "sync.Initialize.3.res.xmlgz"
    with gzip.open(path, "wt") as output:
        output.write(f"<response><AccountId>another</AccountId><StatusCode>Success</StatusCode>{init}</response>")
    assert list(iter_sync_mailbox_guids(tmp_path)) == []


def test_search_message_observation_preserves_typed_metadata(tmp_path):
    from hxdecode.sync_folders import iter_search_message_observations

    header = message("item-1").replace(
        "</MessageHeader>",
        "<SentTime>2026-10-01T03:00:00Z</SentTime>"
        "<ImmConversationId>conversation-1</ImmConversationId>"
        "<ImmThreadId>thread-1</ImmThreadId><UnReadCount>2</UnReadCount>"
        "<IsReadReceiptRequested>1</IsReadReceiptRequested><IsReadReceiptPending>0</IsReadReceiptPending>"
        "<HasAttachment>1</HasAttachment><ReceivedOrRenewTime>2026-10-01T03:01:00Z</ReceivedOrRenewTime>"
        "<ItemClass_Substrate>IPM.Note</ItemClass_Substrate><Size>1234</Size>"
        "<IsRepliedMail>1</IsRepliedMail><IsForwardedMail>0</IsForwardedMail>"
        "<LastModifiedTime>2026-10-01T03:02:00Z</LastModifiedTime><Importance>High</Importance>"
        "<IsPinned>0</IsPinned><Flagged>1</Flagged><IsExternalSender_Substrate>1</IsExternalSender_Substrate>"
        "<MentionedMe>0</MentionedMe>"
        "<Preview>PII:fixture</Preview></MessageHeader>",
    )
    write_log(tmp_path, "SubstrateSearchQueryV2", 1,
              f"<StatusCode>Success</StatusCode><MessageResult>{header}</MessageResult>")
    observation, = iter_search_message_observations(tmp_path)
    assert observation.sent_at == "2026-10-01T03:00:00+00:00"
    assert observation.conversation_id == "conversation-1"
    assert observation.has_attachment is True
    assert observation.received_or_renewed_at == "2026-10-01T03:01:00+00:00"
    assert observation.message_class == "IPM.Note"
    assert observation.reported_size_bytes == 1234
    assert observation.replied is True and observation.forwarded is False
    assert observation.preview_state == "redacted"
    assert observation.thread_id == "thread-1"
    assert observation.unread_count == 2
    assert observation.read_receipt_requested is True and observation.read_receipt_pending is False
    assert observation.last_modified_at == "2026-10-01T03:02:00+00:00"
    assert observation.importance == "High"
    assert observation.pinned is False and observation.flagged is True
    assert observation.external_sender is True and observation.mentioned_me is False
    assert "PII:fixture" not in repr(observation)


def test_directory_recipients_require_success_and_direct_typed_entries(tmp_path):
    from hxdecode.sync_recipients import iter_directory_recipients

    payload = (
        "<SyncRecipients><Recipients><EmailAddress>PII:fixture</EmailAddress>"
        "<EmailAddressType>Mailbox (2)</EmailAddressType><IsExternal>0</IsExternal>"
        "<RecipientSource>Directory</RecipientSource><PeopleSubtype_Substrate>Person</PeopleSubtype_Substrate>"
        "<PersonId>PII:person</PersonId><ReferenceId>fixture-ref</ReferenceId></Recipients>"
        "<Recipients><EmailAddress>sample@example.test</EmailAddress></Recipients>"
        "<Recipients><EmailAddress>first@example.test</EmailAddress>"
        "<EmailAddress>other@example.test</EmailAddress></Recipients></SyncRecipients>"
    )
    write_log(tmp_path, "SyncRecipients", 1, "<StatusCode>Success</StatusCode>" + payload)
    write_log(tmp_path, "SyncRecipients", 2, "<StatusCode>Failure</StatusCode>" + payload)
    rows = list(iter_directory_recipients(tmp_path))
    assert len(rows) == 3
    assert rows[0].address is None and rows[0].address_token == "PII:fixture"
    assert rows[0].recipient_type == "Mailbox (2)" and rows[0].external is False
    assert rows[0].recipient_source == "Directory" and rows[0].people_subtype == "Person"
    assert (rows[0].person_id_state, rows[0].reference_id_state, rows[0].mri_state) == (
        "redacted", "visible", "unavailable",
    )
    assert "PII:person" not in repr(rows[0])
    assert rows[1].address == "sample@example.test" and rows[1].address_token is None
    assert rows[2].address is None and rows[2].address_token is None


def test_request_context_keeps_typed_item_ids_and_exact_attachment_suffix(tmp_path):
    from hxdecode.sync_actions import iter_sync_request_contexts

    guid = "01234567-89ab-cdef-0123-456789abcdef"
    item = "01" * 51
    attachment = item + "0112001000" + "02" * 16
    write_log(tmp_path, "GetMessage", 1,
              f"<RequestGuid>{guid}</RequestGuid>"
              f"<MessageData><ImmId>{item}</ImmId></MessageData>"
              f"<Attachment><ImmId>{attachment}</ImmId></Attachment>"
              f"<Ignored><ImmId>{item}</ImmId></Ignored>")
    context, = iter_sync_request_contexts(tmp_path, {guid})
    assert context[-1] == [(item, "Attachment", attachment), (item, "MessageData", "")]


def test_message_data_preserves_body_redaction_and_fragment_bounds(tmp_path):
    write_log(tmp_path, "GetFolder", 1, folder())
    header = message("item-1")
    body = (
        "<FullBody><Value>PII:fixture</Value><HeaderBodyFragments><Start>0</Start><End>42</End>"
        "</HeaderBodyFragments><HeaderBodyFragments><Start>99</Start><End>12</End>"
        "</HeaderBodyFragments></FullBody>"
    )
    write_log(tmp_path, "GetMessage", 1,
              f"<FlattenedMessage>{header}<MessageData><ImmId>item-1</ImmId>{body}</MessageData></FlattenedMessage>")
    index = SyncFolderIndex(tmp_path)
    when = datetime(2026, 10, 1, 3, 4, 5, tzinfo=timezone.utc)
    observation = index.data_observation(index.resolve(["<fixture@example.test>"], when))
    assert observation.full_body_value_state == "redacted"
    assert observation.full_body_fragment_bounds == ((0, 42),)
    assert "PII:fixture" not in repr(observation)


def test_search_person_address_audit_uses_typed_fields(tmp_path):
    from hxdecode.sync_recipients import iter_search_person_address_states

    write_log(tmp_path, "SearchSuggestion", 1,
              "<StatusCode>Success</StatusCode><PeopleSuggestion>"
              "<EmailAddress>PII:fixture</EmailAddress><EmailAddress>person@example.test</EmailAddress>"
              "</PeopleSuggestion><Other><EmailAddress>ignored@example.test</EmailAddress></Other>")
    assert list(iter_search_person_address_states(tmp_path)) == [
        ("account", "PeopleSuggestion", "redacted"), ("account", "PeopleSuggestion", "visible"),
    ]


def test_message_properties_require_a_matching_item_and_withhold_conflicts(tmp_path):
    header = message("item-1")
    data = (
        "<CreatedTime>2026-10-01T03:00:00Z</CreatedTime><Draft>0</Draft>"
        "<HasQuotedText>1</HasQuotedText><IsSenderUnverified_Substrate>1</IsSenderUnverified_Substrate>"
        "<UniqueBody><BodyHashKey>fixture-unique-hash</BodyHashKey><IsTruncated>0</IsTruncated>"
        "<Value>PII:quoted-fixture</Value></UniqueBody><IsUniqueAndFullBodyIdentical>0</IsUniqueAndFullBodyIdentical>"
    )
    write_log(tmp_path, "GetMessage", 1,
              f"<FlattenedMessage>{header}<MessageData><ImmId>different</ImmId>{data}</MessageData></FlattenedMessage>"
              f"<FlattenedMessage>{header}<MessageData><ImmId>item-1</ImmId>{data}</MessageData></FlattenedMessage>")
    properties, = SyncFolderIndex(tmp_path).message_properties()
    assert properties.created_at == datetime(2026, 10, 1, 3, tzinfo=timezone.utc)
    assert properties.is_draft is False and properties.has_quoted_text is True
    assert properties.is_sender_unverified is True and properties.last_modified_at is None
    assert properties.unique_body_hash_key == "fixture-unique-hash"
    assert properties.unique_body_value_state == "redacted"
    assert properties.unique_body_is_truncated is False and properties.unique_and_full_body_identical is False
    assert "PII:quoted-fixture" not in repr(properties)
    disagreeing = data.replace("<Draft>0</Draft>", "<Draft>1</Draft>")
    write_log(tmp_path, "GetMessage", 2,
              f"<FlattenedMessage>{header}<MessageData><ImmId>item-1</ImmId>{disagreeing}</MessageData></FlattenedMessage>")
    assert list(SyncFolderIndex(tmp_path).message_properties()) == []


def test_typed_mentions_corroborate_item_and_hide_diagnostic_addresses(tmp_path):
    mention = (
        "<FullMention><Id>PII:mention</Id><CreatedDateTime>2026-10-01T03:00:00Z</CreatedDateTime>"
        "<CreatedBy><Address>PII:creator</Address></CreatedBy>"
        "<Mentioned><Name>Fixture Name</Name><Address>person@example.test</Address></Mentioned></FullMention>"
    )
    header = message("item-1")
    write_log(tmp_path, "GetMessage", 1,
              f"<FlattenedMessage>{header}<MessageData><ImmId>other</ImmId>{mention}</MessageData></FlattenedMessage>"
              f"<FlattenedMessage>{header}<MessageData><ImmId>item-1</ImmId>{mention}</MessageData></FlattenedMessage>")
    row, = SyncFolderIndex(tmp_path).message_mentions()
    assert row.item_id == "item-1" and row.position == 1
    assert row.mention_id is None and row.creator_address is None and row.creator_address_redacted
    assert row.mentioned_address == "person@example.test" and not row.mentioned_address_redacted
    assert "PII:" not in repr(row)


def test_attachment_download_retains_paired_request_time(tmp_path):
    from hxdecode.sync_actions import iter_attachment_download_observations

    for index, request_time in enumerate(("2026-10-02T03:04:04Z", "2026-10-02T03:04:06Z")):
        guid = "01234567-89ab-cdef-0123-456789abcdef" if index == 0 else "11234567-89ab-cdef-0123-456789abcdef"
        write_log(tmp_path, "GetAttachment", index,
                  f"<RequestGuid>{guid}</RequestGuid><StatusCode>Success</StatusCode>"
                  "<GetAttachment><Attachment><ImmId>fixture</ImmId><Start>0</Start>"
                  "<Length>12</Length><Size>12</Size></Attachment></GetAttachment>")
        path = tmp_path / "Osa" / f"sync.GetAttachment.{index}.req.xmlgz"
        with gzip.open(path, "wt") as out:
            out.write(f"<request><AccountId>account</AccountId><RequestGuid>{guid}</RequestGuid>"
                      f"<LogTime>{request_time}</LogTime><GetAttachment><ImmId>fixture</ImmId></GetAttachment></request>")
    first, second = sorted(iter_attachment_download_observations(tmp_path), key=lambda row: row.request_guid)
    assert first.requested_at == "2026-10-02T03:04:04+00:00" and first.bytes_reported == 12
    assert second.requested_at is None and second.bytes_reported == 12


def test_attachment_ranges_exclude_overruns_and_keep_redaction_state(tmp_path):
    from hxdecode.sync_actions import iter_attachment_download_observations, iter_attachment_range_observations

    guid = "01234567-89ab-cdef-0123-456789abcdef"
    write_log(tmp_path, "GetAttachment", 1,
              f"<RequestGuid>{guid}</RequestGuid><StatusCode>Success</StatusCode><GetAttachment>"
              "<Attachment><ImmId>fixture</ImmId><Start>4</Start><Length>6</Length><Size>12</Size>"
              "<Body>PII:fixture-range</Body></Attachment>"
              "<Attachment><ImmId>fixture</ImmId><Start>10</Start><Length>4</Length><Size>12</Size></Attachment>"
              "</GetAttachment>")
    path = tmp_path / "Osa" / "sync.GetAttachment.1.req.xmlgz"
    with gzip.open(path, "wt") as out:
        out.write(f"<request><AccountId>account</AccountId><RequestGuid>{guid}</RequestGuid>"
                  "<GetAttachment><ImmId>fixture</ImmId></GetAttachment></request>")
    row, = iter_attachment_range_observations(tmp_path)
    assert (row.start_byte, row.length_bytes, row.total_bytes) == (4, 6, 12)
    assert row.payload_state == "redacted" and not row.is_full
    assert "PII:" not in repr(row)
    assert list(iter_attachment_download_observations(tmp_path)) == []


def test_recipient_history_counts_distinct_lists_without_exporting_values(tmp_path):
    redacted = "<To><EmailAddress>pii:abc123</EmailAddress></To>"
    visible = "<To><EmailAddress>fixture@example.test</EmailAddress></To>"
    mixed = redacted + "<Cc><EmailAddress>other@example.test</EmailAddress></Cc>"
    for number, (day, item, recipients) in enumerate([
        (1, "item", redacted), (1, "item", redacted), (1, "item", ""),
        (2, "item", visible), (2, "item", mixed), (2, "different", visible),
    ], 1):
        entry = f"<FlattenedMessage>{message('item')}<MessageData><ImmId>{item}</ImmId>"
        write_log(tmp_path, "GetMessage", number, entry + recipients + "</MessageData></FlattenedMessage>",
                  f"2026-10-0{day}T03:04:05Z")

    [coverage] = list(SyncFolderIndex(tmp_path).recipient_history_coverage())
    assert (coverage.observations, coverage.omitted_observations) == (4, 1)
    assert (coverage.visible_observations, coverage.redacted_observations) == (2, 2)
    assert (coverage.distinct_explicit_lists, coverage.conflicting_timestamps) == (3, 1)


def test_folder_order_provenance_distinguishes_responses_with_the_same_time(tmp_path):
    first = "<View><ImmId>first</ImmId><DisplayName>First</DisplayName></View>"
    second = "<View><ImmId>second</ImmId><DisplayName>Second</DisplayName></View>"
    third = "<View><ImmId>third</ImmId><DisplayName>Third</DisplayName></View>"
    write_log(tmp_path, "GetFolder", 1, first + second)
    write_log(tmp_path, "GetFolder", 2, first + second)
    write_log(tmp_path, "GetFolder", 3, third)
    entries = {entry.folder_id: entry for entry in SyncFolderIndex(tmp_path).folder_catalog()}
    assert entries["first"].response_order_key == entries["second"].response_order_key
    assert entries["first"].response_order_key != entries["third"].response_order_key
    assert entries["first"].response_position == entries["third"].response_position == 0
    write_log(tmp_path, "GetFolder", 4, first + third)
    entries = {entry.folder_id: entry for entry in SyncFolderIndex(tmp_path).folder_catalog()}
    assert entries["first"].response_order_key is None
