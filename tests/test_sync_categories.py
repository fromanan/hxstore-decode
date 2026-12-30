import gzip
import os

from hxdecode.sync_categories import iter_master_categories


def write_master_response(profile, sequence, stamp, name, *, status="Success"):
    folder = profile / "Osa"
    folder.mkdir(exist_ok=True)
    path = folder / f"fixture.GetMasterCategoryList.{sequence}.res.xmlgz"
    with gzip.open(path, "wt") as stream:
        stream.write(f"""
        <response><AccountId>fixture-account</AccountId><LogTime>{stamp}</LogTime><StatusCode>{status}</StatusCode>
          <GetMasterCategoryList><MasterCategoryList><Id>pii:0123456789abcdef</Id>
            <CategoryName>{name}</CategoryName><Color>5</Color>
          </MasterCategoryList></GetMasterCategoryList>
        </response>
        """)
    return path


def test_master_categories_use_successful_sync_time_instead_of_file_time(tmp_path):
    old = write_master_response(tmp_path, 1, "2026-10-01T12:00:00Z", "Old")
    new = write_master_response(tmp_path, 2, "2026-10-02T12:00:00Z", "Planning")
    write_master_response(tmp_path, 3, "2026-10-03T12:00:00Z", "Failed", status="Failed")
    os.utime(old, (1000, 1000))
    os.utime(new, (500, 500))
    [category] = iter_master_categories(tmp_path)
    assert category.id_is_redacted
    assert category.category_id == "pii:0123456789abcdef"
    assert (category.label, category.observed_at) == ("Planning", "2026-10-02T12:00:00+00:00")


def test_master_categories_withhold_conflicting_snapshots_at_the_same_time(tmp_path):
    stamp = "2026-10-02T12:00:00Z"
    write_master_response(tmp_path, 1, stamp, "Planning")
    write_master_response(tmp_path, 2, stamp, "Other")
    assert list(iter_master_categories(tmp_path)) == []


def test_account_categories_keep_successful_snapshot_after_failed_response(tmp_path):
    from hxdecode.sync_categories import iter_sync_categories

    folder = tmp_path / "Osa"
    folder.mkdir()
    for day, status in [(1, "Ok"), (2, "Failed")]:
        path = folder / f"fixture.GetCategoryList.{day}.res.xmlgz"
        with gzip.open(path, "wt") as stream:
            stream.write(f"""
            <response><AccountId>fixture-account</AccountId>
              <LogTime>2026-10-0{day}T12:00:00Z</LogTime><StatusCode>{status}</StatusCode>
              <Content><Category><Id>{day}</Id><Name>Planning</Name></Category></Content>
            </response>
            """)
    [category] = iter_sync_categories(tmp_path)
    assert category.category_id == "1"


def test_calendar_category_update_requires_matching_acknowledged_item(tmp_path):
    from hxdecode.sync_actions import iter_calendar_category_updates

    folder = tmp_path / "Osa"
    folder.mkdir()
    for sequence, response_item in [(1, "event"), (2, "different-event")]:
        context = (f"<AccountId>account</AccountId><RequestGuid>req-{sequence}</RequestGuid>"
                   "<LogTime>2026-10-01T12:00:00Z</LogTime>")
        request = ("<ImmId>event</ImmId><ImmCalendarId>calendar</ImmCalendarId>"
                   "<CategoryList><Categories>Planning</Categories>"
                   "<Categories>pii:opaque</Categories></CategoryList>")
        for suffix, root, content in (
            ("req", "request", f"<UpdateEvent>{request}</UpdateEvent>"),
            ("res", "response", f"<StatusCode>Success</StatusCode><UpdateEvent>"
                                f"<ImmId>{response_item}</ImmId></UpdateEvent>"),
        ):
            with gzip.open(folder / f"sync.UpdateEvent.{sequence}.{suffix}.xmlgz", "wt") as stream:
                stream.write(f"<{root}>{context}{content}</{root}>")
    [update] = iter_calendar_category_updates(tmp_path, category_catalog={
        ("account", "pii:opaque"): {"catalog-id"},
        ("account", "Planning"): {"ambiguous-1", "ambiguous-2"},
        ("other-account", "pii:opaque"): {"unrelated-id"},
    })
    assert update.catalog_category_ids == ("catalog-id",)
    assert (update.item_id, update.calendar_id) == ("event", "calendar")
    assert update.category_names == ("Planning",)
    assert update.redacted_category_count == 1


def test_folder_enumeration_preserves_explicit_membership(tmp_path):
    from hxdecode.sync_actions import iter_folder_message_observations

    folder = tmp_path / "Osa"
    folder.mkdir()
    operation = "GetMessageIdInFolderV2"
    for seq, search_folder in [(1, ""), (2, "search")]:
        context = (f"<AccountId>account</AccountId><RequestGuid>request-{seq}</RequestGuid>"
                   "<LogTime>2026-10-01T12:00:00Z</LogTime>")
        for suffix, root, content in (
            ("req", "request", "<FolderImmId_Substrate>folder</FolderImmId_Substrate>"),
            ("res", "response", f"<SearchFolderId_Substrate>{search_folder}</SearchFolderId_Substrate>"
                                "<MessageIds_Substrate><ImmId>item</ImmId></MessageIds_Substrate>"),
        ):
            status = "<StatusCode>Success</StatusCode>" if suffix == "res" else ""
            with gzip.open(folder / f"sync.{operation}.{seq}.{suffix}.xmlgz", "wt") as stream:
                stream.write(f"<{root}>{context}{status}<{operation}_Substrate>"
                             f"{content}</{operation}_Substrate></{root}>")
    [record] = iter_folder_message_observations(tmp_path)
    assert (record.account_id, record.folder_id, record.item_id) == ("account", "folder", "item")


def test_category_audit_counts_mail_actions_separately_from_calendar_and_catalog(tmp_path):
    from hxdecode.sync_categories import audit_sync_category_fields

    folder = tmp_path / "Osa"
    folder.mkdir()
    payloads = (
        ("req", "<request><UpdateMessage_Substrate><MessageHeader><Keywords/></MessageHeader>"
                "</UpdateMessage_Substrate></request>"),
        ("res", "<response><GetMessage><FlattenedMessage CategoryId='fixture'/></GetMessage></response>"),
        ("req", "<request><MoveMessage><ImmId>fixture</ImmId></MoveMessage></request>"),
        ("res", "<response><GetMessage><Appointment><Categories/></Appointment></GetMessage></response>"),
        ("res", "<response><GetMasterCategoryList><Category/></GetMasterCategoryList></response>"),
        ("res", "<response><GetNotification><UpdatedMessageHeader/><Category/></GetNotification></response>"),
        ("res", "<response><GetMessageIdInFolderV2_Substrate><Keywords/></GetMessageIdInFolderV2_Substrate></response>"),
        ("res", "<response><GetMessageHeaders><HasMoreMessages/></GetMessageHeaders></response>"),
    )
    for number, (suffix, xml) in enumerate(payloads):
        with gzip.open(folder / f"fixture.{number}.{suffix}.xmlgz", "wt") as stream:
            stream.write(xml)
    with gzip.open(folder / "fixture.GetMessageHeaders.0.res.xmlgz", "wt") as stream:
        stream.write("<response><Content><Keywords/></Content></response>")

    with gzip.open(folder / "fixture.GetMessageHeaders.1.res.xmlgz", "wt") as stream:
        stream.write("<response><Content>")

    counts = audit_sync_category_fields(tmp_path)
    assert counts["response", "capture_files"] == counts["response", "parsed_documents"] + 1
    assert counts["response", "unparsed_captures"] == 1
    assert counts["response", "unparsed_mail_operation_captures"] == 1
    assert counts["request", "mail_action_documents"] == 2
    assert counts["request", "mail_action"] == 1
    assert counts["request", "mail"] == 0
    assert counts["response", "mail_documents"] == 6
    assert counts["response", "mail"] == 3
    assert counts["response", "mail_adjacent_category_documents"] == 1
    assert counts["response", "calendar"] == 1
    assert counts["response", "other"] == 2

def test_category_audit_accepts_property_names_without_counting_message_text(tmp_path):
    from hxdecode.sync_categories import audit_sync_category_fields

    folder = tmp_path / "Osa"
    folder.mkdir()
    documents = (
        "<ExtendedFieldURI PropertyName='Keywords'/>",
        "<ExtendedProperty><PropertyName>PidNameKeywords</PropertyName></ExtendedProperty>",
        "<FieldURI FieldURI='item:Categories'/>",
        "<Property Name='urn:schemas:mailheader:keywords'/>",
        "<Subject Name='Keywords'>Categories</Subject><Body>PidNameKeywords</Body>",
    )
    for number, content in enumerate(documents):
        with gzip.open(folder / f"fixture.GetMessage.{number}.res.xmlgz", "wt") as stream:
            stream.write(f"<response><GetMessage><MessageData>{content}</MessageData></GetMessage></response>")

    counts = audit_sync_category_fields(tmp_path)
    assert counts["response", "mail_documents"] == 5
    assert counts["response", "mail"] == 4
    assert counts["response", "mail_named_property_fields"] == 4


def test_category_audit_scopes_generic_content_using_capture_operation(tmp_path):
    from hxdecode.sync_categories import audit_sync_category_fields

    folder = tmp_path / "Osa"
    folder.mkdir()
    captures = (
        ("SetMessageProperties_Substrate", "req",
         "<Content><ExtendedProperty><Name>Keywords</Name></ExtendedProperty></Content>"),
        ("GetMessageHeaderById", "res",
         "<Content><Subject><Name>Keywords</Name></Subject></Content>"),
        ("GetMessageHeaderById", "res",
         "<Content><Appointment><Categories/></Appointment></Content>"),
    )
    for number, (operation, suffix, content) in enumerate(captures):
        with gzip.open(folder / f"fixture.{operation}.{number}.{suffix}.xmlgz", "wt") as stream:
            root = "request" if suffix == "req" else "response"
            stream.write(f"<{root}>{content}</{root}>")

    counts = audit_sync_category_fields(tmp_path)
    assert counts["request", "mail_action"] == 1
    assert counts["request", "mail_action_named_property_fields"] == 1
    assert counts["response", "mail_documents"] == 2
    assert counts["response", "mail"] == 0
    assert counts["response", "calendar"] == 1
