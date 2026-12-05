from datetime import datetime, timezone
import gzip

from hxdecode.sync_calendar import iter_appointment_observations


def write_response(tmp_path, operation, data, *, index=1, status="Success"):
    log_dir = tmp_path / "Osa"
    log_dir.mkdir(exist_ok=True)
    root = f"""<response xmlns="urn:fixture">
      <AccountId>fixture-account</AccountId>
      <LogTime>2026-01-24T11:00:00Z</LogTime><StatusCode>{status}</StatusCode>
      <{operation}>{data}</{operation}>
    </response>"""
    (log_dir / f"fixture.{operation}.{index}.res.xmlgz").write_bytes(gzip.compress(root.encode()))


def event_fields(start="2026-01-25T09:00:00Z", end="2026-01-25T09:30:00Z"):
    return f"""<ImmId>fixture-event</ImmId><ImmCalendarId>fixture-calendar</ImmCalendarId><GlobalObjectId>calendar-event</GlobalObjectId>
      <StartTime>{start}</StartTime><EndTime>{end}</EndTime>
      <Title>pii:redacted title</Title><Location>Room 1</Location>
      <IsAllDay>0</IsAllDay><IsCancelled>1</IsCancelled><HasAttachments>0</HasAttachments>
      <Categories>Planning</Categories><Categories>pii:redacted category</Categories>
      <Categories>Planning</Categories>
    """


def test_reads_explicit_appointment_header_and_preserves_redaction(tmp_path):
    write_response(tmp_path, "SyncAppointmentHeader", f"<AppointmentHeader><ViewItem>{event_fields()}</ViewItem></AppointmentHeader>")
    [observation] = iter_appointment_observations(tmp_path)
    assert observation.starts_at == datetime(2026, 1, 25, 9, tzinfo=timezone.utc)
    assert observation.observed_at == datetime(2026, 1, 24, 11, tzinfo=timezone.utc)
    assert observation.operation == "SyncAppointmentHeader"
    assert observation.global_object_id == "calendar-event"
    assert observation.title is None
    assert observation.location == "Room 1"
    assert observation.cancelled is True
    assert observation.all_day is False
    assert observation.category_names == ("Planning",)
    assert observation.redacted_category_count == 1


def test_preserves_same_item_at_different_occurrence_times(tmp_path):
    write_response(tmp_path, "GetAppointmentBody", f"<Item>{event_fields()}</Item>")
    write_response(tmp_path, "GetAppointmentBody", f"<Item>{event_fields('2026-01-26T09:00:00Z', '2026-01-26T10:00:00Z')}</Item>", index=2)
    rows = list(iter_appointment_observations(tmp_path))
    assert len(rows) == 2 and rows[0].item_id == rows[1].item_id
    assert rows[0].starts_at != rows[1].starts_at


def test_rejects_unrelated_nodes_unsuccessful_response_and_invalid_bounds(tmp_path):
    write_response(tmp_path, "GetAppointmentBody", f"<Other><Item>{event_fields()}</Item></Other>")
    write_response(tmp_path, "GetAppointmentBody", f"<Item>{event_fields()}</Item>", index=2, status="Unauthorized")
    write_response(tmp_path, "GetAppointmentBody", f"<Item>{event_fields(end='2026-01-24T09:00:00Z')}</Item>", index=3)
    assert list(iter_appointment_observations(tmp_path)) == []



def test_calendar_categories_require_unique_catalog_id_in_same_account(tmp_path):
    write_response(tmp_path, "GetAppointmentBody", f"<Item>{event_fields()}</Item>")
    catalog = {
        ("fixture-account", "pii:redacted category"): {"category-1"},
        ("another-account", "pii:redacted category"): {"other-category"},
        ("fixture-account", "Planning"): {"ambiguous-1", "ambiguous-2"},
    }
    [observation] = iter_appointment_observations(tmp_path, category_catalog=catalog)
    assert observation.catalog_category_ids == ("category-1",)
    assert observation.category_names == ("Planning",)


def test_binary_calendar_reference_requires_full_identifier_and_both_interval_times(tmp_path):
    import struct
    from dataclasses import replace

    from hxdecode.sync_calendar import CalendarReferenceIndex

    write_response(tmp_path, "GetAppointmentBody", f"<Item>{event_fields()}</Item>")
    [event] = iter_appointment_observations(tmp_path)
    ident = "synthetic-event-identifier-001"
    index = CalendarReferenceIndex([replace(event, global_object_id=ident)])
    epoch = datetime(1, 1, 1, tzinfo=timezone.utc)

    def ticks(value):
        delta = value - epoch
        return struct.pack("<Q", (delta.days * 86400 + delta.seconds) * 10_000_000)

    data = ident.encode("utf-16-le") + ticks(event.starts_at)
    [ref] = index.references(data)
    assert ref.utf16_offset == 0 and ref.matching_intervals == ()
    [ref] = index.references(data + ticks(event.ends_at))
    assert ref.matching_intervals == ((event.starts_at.isoformat(), event.ends_at.isoformat()),)
    assert ref.matching_interval_offsets == (
        (event.starts_at.isoformat(), event.ends_at.isoformat(), len(data) - 8, len(data)),
    )
    same_time = CalendarReferenceIndex([replace(event, global_object_id=ident, ends_at=event.starts_at)])
    [single_timestamp] = same_time.references(data)
    assert single_timestamp.matching_intervals == ()
    [two_timestamps] = same_time.references(data + ticks(event.starts_at))
    assert two_timestamps.matching_interval_offsets[0][2:] == (len(data) - 8, len(data))
    assert not list(index.references(data[2:]))
    binary = bytes.fromhex("040000008200e00074c5b7101a82e008") + bytes(20) + b"\x04\0\0\0test"
    binary_index = CalendarReferenceIndex([replace(event, global_object_id=binary.hex())])
    start, end = ticks(event.starts_at), ticks(event.ends_at)
    [reference] = binary_index.references(b"prefix" + binary + start + end)
    assert reference.binary_offset == 6 and reference.ascii_offset is None and reference.utf16_offset is None
    assert reference.matching_intervals == ((event.starts_at.isoformat(), event.ends_at.isoformat()),)
    assert not list(binary_index.references(binary[:-1] + start + end))
    invalid = binary[:-8] + b"\x08\0\0\0test"
    invalid_index = CalendarReferenceIndex([replace(event, global_object_id=invalid.hex())])
    assert not list(invalid_index.references(invalid + start + end))


def test_reads_category_assignments_on_typed_exceptional_occurrences(tmp_path):
    occurrence = event_fields().replace("fixture-event", "exception-item")
    original = "<OriginalStartDate>2026-01-25T08:00:00Z</OriginalStartDate>"
    write_response(tmp_path, "SyncAppointmentHeader", (
        f"<AppointmentHeader><ExceptionalOccurrence>{occurrence}{original}</ExceptionalOccurrence>"
        f"<ExceptionalOccurrence>{occurrence}</ExceptionalOccurrence></AppointmentHeader>"
        f"<ExceptionalOccurrence>{occurrence}{original}</ExceptionalOccurrence>"
    ))
    [event] = iter_appointment_observations(
        tmp_path, category_catalog={("fixture-account", "Planning"): {"planning"}},
    )
    assert event.item_id == "exception-item"
    assert event.original_start == datetime(2026, 1, 25, 8, tzinfo=timezone.utc)
    assert event.catalog_category_ids == ("planning",)



def test_preserves_weekly_pattern_and_rejects_invalid_day_masks(tmp_path):
    pattern = (
        "<Pattern><PatternType>Weekly (1)</PatternType>"
        "<StartDate>2026-01-25T00:00:00Z</StartDate><EndDate>2026-03-01T00:00:00Z</EndDate>"
        "<Interval>2</Interval><DaysOfWeek>62 (62)</DaysOfWeek>"
        "<FirstDayOfWeek>Sunday (1)</FirstDayOfWeek></Pattern>"
    )
    settings = (
        "<StartTimeZoneId>Eastern Standard Time</StartTimeZoneId><EndTimeZoneId>UTC</EndTimeZoneId>"
        "<IsOrganizer>1</IsOrganizer><DoNotForwardMeeting>0</DoNotForwardMeeting>"
        "<CreatedTime>2026-01-24T03:00:00Z</CreatedTime><LastModifiedTime>invalid</LastModifiedTime>"
    )
    write_response(tmp_path, "GetAppointmentBody", f"<Item>{event_fields()}{pattern}{settings}</Item>")
    write_response(tmp_path, "GetAppointmentBody",
                   f"<Item>{event_fields()}{pattern.replace('62 (62)', '128 (128)')}</Item>", index=2)
    valid, invalid = iter_appointment_observations(tmp_path)
    recurrence = valid.weekly_recurrence
    assert (recurrence.interval_weeks, recurrence.days_mask, recurrence.first_day_bit) == (2, 62, 1)
    assert recurrence.end_date == datetime(2026, 3, 1, tzinfo=timezone.utc)
    assert invalid.weekly_recurrence is None
    assert (valid.start_time_zone_id, valid.end_time_zone_id) == ("Eastern Standard Time", "UTC")
    assert valid.is_organizer is True and valid.do_not_forward is False
    assert valid.created_at == datetime(2026, 1, 24, 3, tzinfo=timezone.utc)
    assert valid.last_modified_at is None and invalid.start_time_zone_id is None



def test_calendar_participants_preserve_role_and_hide_raw_redaction_token(tmp_path):
    parties = (
        "<Organizer><SmtpAddress>organizer@example.test</SmtpAddress></Organizer>"
        "<Attendee><PersonInfo><SmtpAddress>pii:participant</SmtpAddress></PersonInfo>"
        "<Status>Accepted (3)</Status><AttendeeType>Required (1)</AttendeeType></Attendee>"
    )
    write_response(tmp_path, "GetAppointmentBody", f"<Item>{event_fields()}{parties}</Item>")
    [event] = iter_appointment_observations(tmp_path)
    organizer, attendee = event.participants
    assert (organizer.role, organizer.address) == ("Organizer", "organizer@example.test")
    assert (attendee.role, attendee.response_status) == ("Required (1)", "Accepted (3)")
    assert attendee.address is None and attendee.address_token == "pii:participant"
    assert "pii:participant" not in repr(event)


def test_global_object_id_validation_and_exception_date():
    from datetime import date
    from hxdecode.sync_calendar import decode_global_object_id

    prefix = "040000008200e00074c5b7101a82e008"
    remainder = "0100000000000000" + "0000000000000000" + "01000000" + "a5"
    clean = prefix + "00000000" + remainder
    assert decode_global_object_id(clean) == (clean, None)
    assert decode_global_object_id(prefix + "07ea0c05" + remainder) == (clean, date(2026, 12, 5))
    assert decode_global_object_id(prefix + "07ea0200" + remainder) is None
    assert decode_global_object_id(clean[:-2]) is None


def test_typed_exception_properties_preserve_repeated_fields(tmp_path):
    fields = event_fields() + "<CalendarItemType>Exception (2)</CalendarItemType>"
    flags = (
        "<ExceptionalProperty>ResponseTime (16)</ExceptionalProperty>"
        "<ExceptionalProperty>Title (1)</ExceptionalProperty>"
        "<ExceptionalProperty>Title (1)</ExceptionalProperty>"
        "<ExceptionalProperty>malformed</ExceptionalProperty>"
    )
    write_response(tmp_path, "GetAppointmentBody", f"<Item>{fields}{flags}</Item>")
    conflict = "<ExceptionalProperty>Body (1)</ExceptionalProperty>"
    write_response(tmp_path, "GetAppointmentBody", f"<Item>{fields}{flags}{conflict}</Item>", index=2)
    first, second = iter_appointment_observations(tmp_path)
    assert first.exceptional_properties == ((1, "Title"), (16, "ResponseTime"))
    assert second.exceptional_properties == ()


def test_embedded_global_object_ids_require_complete_valid_records():
    from hxdecode.sync_calendar import iter_embedded_global_object_ids

    raw = bytes.fromhex("040000008200e00074c5b7101a82e008") + bytes(20) + b"\x03\0\0\0xyz"
    for encoding, encoded in (
        ("binary", raw), ("ascii", raw.hex().upper().encode()),
        ("utf-16-le", raw.hex().upper().encode("utf-16-le")),
    ):
        assert list(iter_embedded_global_object_ids(b"\xff" + encoded + b"\xff")) == [(1, encoding, raw.hex())]
        assert not list(iter_embedded_global_object_ids(encoded[:-1]))


def test_calendar_interval_candidate_requires_field_markers_and_order():
    from hxdecode.sync_calendar import decode_calendar_interval_candidate

    payload = bytearray(321)
    payload[:8] = bytes.fromhex("fe29ee9600000000")
    payload[8:16] = (638000018000000000).to_bytes(8, "little")
    payload[16:24] = bytes.fromhex("ff3f37f47528ca2b")
    payload[32:40] = (638000000000000000).to_bytes(8, "little")
    begins, finishes = decode_calendar_interval_candidate(bytes(payload), 320)
    assert (finishes - begins).total_seconds() == 1800
    payload[8:16] = payload[32:40]
    assert decode_calendar_interval_candidate(bytes(payload), 320) is None
    payload[8:16] = (638000018000000000).to_bytes(8, "little")
    payload[16] ^= 1
    assert decode_calendar_interval_candidate(bytes(payload), 320) is None
