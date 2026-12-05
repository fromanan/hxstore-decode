"""Read typed appointment observations from local Outlook sync responses."""

from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
import re
from typing import Iterator, Mapping, Set

from hxdecode.sync_folders import (
    RESPONSE_NAME,
    boolean,
    fields,
    is_diagnostic_token,
    read_response,
    sync_timestamp,
    tag,
    visible_value,
)


_OPERATIONS = {
    "SyncAppointmentHeader": (
        ("AppointmentHeader", "ViewItem"),
        ("AppointmentHeader", "ExceptionalOccurrence"),
    ),
    "GetAppointmentBody": (("Item",),),
}


@dataclass(frozen=True, slots=True)
class WeeklyRecurrence:
    start_date: datetime
    end_date: datetime
    interval_weeks: int
    days_mask: int
    first_day_bit: int


def _weekly_recurrence(node):
    patterns = [child for child in node if tag(child) == "Pattern"]
    if len(patterns) != 1:
        return None
    values = fields(patterns[0])
    if values.get("PatternType") != "Weekly (1)":
        return None
    start = sync_timestamp(values.get("StartDate", ""))
    end = sync_timestamp(values.get("EndDate", ""))
    interval = values.get("Interval", "")
    if start is None or end is None or end < start or not re.fullmatch(r"[1-9][0-9]{0,2}", interval):
        return None

    def enum_value(field):
        match = re.fullmatch(r"[A-Za-z0-9]+ \(([0-9]{1,3})\)", values.get(field, ""))
        return int(match[1]) if match else 0

    days = enum_value("DaysOfWeek")
    first_day = enum_value("FirstDayOfWeek")
    if not 1 <= days <= 127 or first_day not in (1, 2, 4, 8, 16, 32, 64):
        return None
    return WeeklyRecurrence(start, end, int(interval), days, first_day)


@dataclass(frozen=True, slots=True)
class AppointmentParticipant:
    role: str
    response_status: str | None
    name: str | None
    address: str | None
    address_token: str | None = field(default=None, repr=False)


def _appointment_participants(node):
    organizers = [child for child in node if tag(child) == "Organizer"]
    parties = [(organizers[0], "Organizer", None)] if len(organizers) == 1 else []
    for attendee in node:
        if tag(attendee) != "Attendee":
            continue
        people = [child for child in attendee if tag(child) == "PersonInfo"]
        if len(people) != 1:
            continue
        details = fields(attendee)
        parties.append((people[0], visible_value(details.get("AttendeeType")) or "Attendee",
                        visible_value(details.get("Status"))))
    participants = []
    for person, role, status in parties:
        values = fields(person)
        address = values.get("SmtpAddress", "")
        token = address if is_diagnostic_token(address) else None
        name = visible_value(values.get("DisplayName"))
        if name or address:
            participants.append(AppointmentParticipant(role, status, name, visible_value(address), token))
    return tuple(participants)


def _exceptional_properties(node):
    properties = {}
    for child in node:
        if tag(child) != "ExceptionalProperty" or len(child):
            continue
        value = (child.text or "").strip()
        match = re.fullmatch(r"([A-Za-z][A-Za-z0-9_]{0,63}) \(([0-9]{1,6})\)", value)
        if match is None:
            continue
        name, number = match.groups()
        code = int(number)
        if code in properties and properties[code] != name:
            return ()
        properties[code] = name
    return tuple(sorted(properties.items()))


@dataclass(frozen=True, slots=True)
class AppointmentObservation:
    """A historical server observation, independent of HxStore record identity."""

    account_id: str
    calendar_id: str
    item_id: str
    starts_at: datetime
    ends_at: datetime
    observed_at: datetime
    operation: str
    title: str | None
    location: str | None
    item_type: str | None
    series_master_id: str | None
    original_start: datetime | None
    all_day: bool | None
    cancelled: bool | None
    meeting: bool | None
    has_attachments: bool | None
    free_busy_status: str | None
    category_names: tuple[str, ...]
    redacted_category_count: int
    global_object_id: str | None = None
    catalog_category_ids: tuple[str, ...] = ()
    weekly_recurrence: WeeklyRecurrence | None = None
    participants: tuple[AppointmentParticipant, ...] = ()
    start_time_zone_id: str | None = None
    end_time_zone_id: str | None = None
    is_organizer: bool | None = None
    responses_requested: bool | None = None
    do_not_forward: bool | None = None
    disallow_new_time_proposal: bool | None = None
    hide_attendees: bool | None = None
    is_online_meeting: bool | None = None
    online_meeting_provider: str | None = None
    reminder_is_set: bool | None = None
    created_at: datetime | None = None
    last_modified_at: datetime | None = None
    exceptional_properties: tuple[tuple[int, str], ...] = ()


def iter_appointment_observations(
    profile: Path, *, category_catalog: Mapping[tuple[str, str], Set[str]] | None = None,
) -> Iterator[AppointmentObservation]:
    """Yield appointment metadata from successful typed sync responses.

    Repeated observations and recurring items can share an item ID, so callers
    should retain the time bounds and observation time when storing results.
    """
    for path in sorted((profile / "Osa").rglob("*.res.xmlgz")):
        match = RESPONSE_NAME.search(path.name)
        operation = match.group(1) if match else ""
        child_paths = _OPERATIONS.get(operation)
        if child_paths is None:
            continue
        root = read_response(path)
        if root is None:
            continue
        context = fields(root)
        account = visible_value(context.get("AccountId"))
        observed = sync_timestamp(context.get("LogTime", ""))
        if not account or observed is None or context.get("StatusCode") != "Success":
            continue

        response_nodes = [node for node in root if tag(node) == operation]
        entries = []
        for child_path in child_paths:
            nodes = response_nodes
            for element_name in child_path:
                nodes = [child for node in nodes for child in node if tag(child) == element_name]
            entries.extend(nodes)
        for node in entries:
            entry = fields(node)
            item_id = visible_value(entry.get("ImmId"))
            calendar_id = visible_value(entry.get("ImmCalendarId"))
            start = sync_timestamp(entry.get("StartTime", ""))
            end = sync_timestamp(entry.get("EndTime", ""))
            if not item_id or not calendar_id or start is None or end is None or end < start:
                continue
            original_start = sync_timestamp(entry.get("OriginalStartDate", ""))
            if tag(node) == "ExceptionalOccurrence" and original_start is None:
                continue
            categories = tuple(dict.fromkeys(
                child.text.strip() for child in node
                if tag(child) == "Categories" and child.text and child.text.strip() and len(child) == 0
            ))
            matching_ids = set()
            if category_catalog:
                for value in categories:
                    ids = category_catalog.get((account, value), ())
                    if len(ids) == 1:
                        matching_ids.update(ids)
            yield AppointmentObservation(
                account_id=account,
                calendar_id=calendar_id,
                item_id=item_id,
                starts_at=start,
                ends_at=end,
                observed_at=observed,
                operation=operation,
                title=visible_value(entry.get("Title")),
                location=visible_value(entry.get("Location")),
                item_type=visible_value(entry.get("CalendarItemType")),
                series_master_id=visible_value(entry.get("ImmSeriesMasterId")),
                original_start=original_start,
                all_day=boolean(entry.get("IsAllDay")),
                cancelled=boolean(entry.get("IsCancelled")),
                meeting=boolean(entry.get("IsMeeting")),
                has_attachments=boolean(entry.get("HasAttachments")),
                free_busy_status=visible_value(entry.get("FreeBusyStatus")),
                category_names=tuple(value for value in categories if not is_diagnostic_token(value)),
                redacted_category_count=sum(is_diagnostic_token(value) for value in categories),
                global_object_id=visible_value(entry.get("GlobalObjectId")),
                catalog_category_ids=tuple(sorted(matching_ids)),
                weekly_recurrence=_weekly_recurrence(node),
                participants=_appointment_participants(node),
                start_time_zone_id=visible_value(entry.get("StartTimeZoneId")),
                end_time_zone_id=visible_value(entry.get("EndTimeZoneId")),
                is_organizer=boolean(entry.get("IsOrganizer")),
                responses_requested=boolean(entry.get("ResponsesRequested")),
                do_not_forward=boolean(entry.get("DoNotForwardMeeting")),
                disallow_new_time_proposal=boolean(entry.get("DisallowNewTimeProposal")),
                hide_attendees=boolean(entry.get("HideAttendees_Substrate")),
                is_online_meeting=boolean(entry.get("IsOnlineMeeting")),
                online_meeting_provider=visible_value(entry.get("OnlineMeetingProvider")),
                reminder_is_set=boolean(entry.get("IsReminderSet")),
                created_at=sync_timestamp(entry.get("CreatedTime", "")),
                last_modified_at=sync_timestamp(entry.get("LastModifiedTime", "")),
                exceptional_properties=_exceptional_properties(node)
                if entry.get("CalendarItemType") == "Exception (2)" else (),
            )


@dataclass(frozen=True, slots=True)
class CalendarBinaryReference:
    global_object_id: str
    ascii_offset: int | None
    utf16_offset: int | None
    matching_intervals: tuple[tuple[str, str], ...]
    matching_interval_offsets: tuple[tuple[str, str, int, int], ...] = ()
    binary_offset: int | None = None


class CalendarReferenceIndex:
    """Corroborate exact GlobalObjectId references inside decoded payloads."""

    def __init__(self, observations):
        from collections import defaultdict
        import struct
        from datetime import timezone

        epoch = datetime(1, 1, 1, tzinfo=timezone.utc)

        def ticks(value):
            delta = value - epoch
            return struct.pack("<Q", (delta.days * 86400 + delta.seconds) * 10_000_000 + delta.microseconds * 10)

        intervals = defaultdict(set)
        for observation in observations:
            identity = observation.global_object_id
            if identity and identity.isascii() and len(identity) >= 24:
                start, end = observation.starts_at, observation.ends_at
                intervals[identity].add((ticks(start), ticks(end), start.isoformat(), end.isoformat()))
        self._entries = tuple(
            (identity, identity.encode("ascii"), identity.encode("utf-16-le"),
             bytes.fromhex(identity) if decode_global_object_id(identity) is not None else None, ranges)
            for identity, ranges in intervals.items()
        )

    def references(self, payload: bytes) -> Iterator[CalendarBinaryReference]:
        for identity, ascii_id, utf16_id, binary_id, intervals in self._entries:
            ascii_offset = payload.find(ascii_id)
            utf16_offset = payload.find(utf16_id)
            binary_offset = payload.find(binary_id) if binary_id is not None else -1
            if ascii_offset < 0 and utf16_offset < 0 and binary_offset < 0:
                continue
            matches = []
            for start_ticks, end_ticks, start, end in intervals:
                start_offset = payload.find(start_ticks)
                if start_offset < 0:
                    continue
                # A zero-length interval still needs two separate timestamp fields.
                search_start = start_offset + len(start_ticks) if start_ticks == end_ticks else 0
                end_offset = payload.find(end_ticks, search_start)
                if end_offset >= 0:
                    matches.append((start, end, start_offset, end_offset))
            matches.sort()
            yield CalendarBinaryReference(
                identity, ascii_offset if ascii_offset >= 0 else None,
                utf16_offset if utf16_offset >= 0 else None,
                tuple((start, end) for start, end, _, _ in matches),
                tuple(matches),
                binary_offset if binary_offset >= 0 else None,
            )


@dataclass(frozen=True, slots=True)
class CalendarCatalogEntry:
    account_id: str
    calendar_id: str
    name: str | None
    parent_group_id: str | None
    is_default: bool | None
    is_shared: bool | None
    can_manage_categories: bool | None
    observed_at: str


def iter_calendar_catalog(profile: Path):
    """Read the latest unambiguous calendar definitions by immutable identity."""
    current = {}
    for path in (profile / "Osa").rglob("*.GetCalendarInfo.*.res.xmlgz"):
        root = read_response(path)
        if root is None:
            continue
        context = fields(root)
        account = visible_value(context.get("AccountId"))
        stamp = sync_timestamp(context.get("LogTime", ""))
        if not account or stamp is None or context.get("StatusCode") != "Success":
            continue
        groups = [fields(node) for node in root.iter() if tag(node) == "CalendarGroups_Substrate"]
        for node in root.iter():
            if tag(node) != "Calendars_Substrate":
                continue
            data = fields(node)
            ident = visible_value(data.get("ImmId"))
            if not ident:
                continue
            capabilities = [fields(child) for child in node if tag(child) == "CalendarCapabilities"]
            can_manage = boolean(capabilities[0].get("CanManageCategories_Substrate")) if len(capabilities) == 1 else None
            group_id = data.get("ParentGroupId")
            group_item = visible_value(data.get("ParentGroupItemId_Substrate"))
            parents = [group for group in groups if group.get("GroupId") == group_id or group.get("ImmId") == group_item]
            verified_parent = (
                group_item if group_id and group_item and len(parents) == 1
                and parents[0].get("GroupId") == group_id and parents[0].get("ImmId") == group_item else None
            )
            entry = CalendarCatalogEntry(
                account, ident, visible_value(data.get("DisplayName")), verified_parent,
                boolean(data.get("IsDefault")), boolean(data.get("IsShared")), can_manage, stamp.isoformat(),
            )
            key = account, ident
            previous = current.get(key)
            if previous is None or stamp > previous[0]:
                current[key] = stamp, entry
            elif stamp == previous[0] and entry != previous[1]:
                current[key] = stamp, None
    for _, entry in current.values():
        if entry is not None:
            yield entry


_GLOBAL_OBJECT_ID_PREFIX = bytes.fromhex("040000008200e00074c5b7101a82e008")


def decode_global_object_id(value: str) -> tuple[str, date | None] | None:
    """Validate a hex GlobalObjectId and return the clean ID and exception date."""
    if len(value) < 80 or len(value) % 2 or re.fullmatch(r"[0-9a-fA-F]+", value) is None:
        return None
    payload = bytes.fromhex(value)
    if (not payload.startswith(_GLOBAL_OBJECT_ID_PREFIX) or payload[28:36] != bytes(8)
            or int.from_bytes(payload[36:40], "little") != len(payload) - 40):
        return None
    date_bytes = payload[16:20]
    exception = None
    if any(date_bytes):
        try:
            exception = date(int.from_bytes(date_bytes[:2], "big"), date_bytes[2], date_bytes[3])
        except ValueError:
            return None
    return (payload[:16] + bytes(4) + payload[20:]).hex(), exception


def iter_embedded_global_object_ids(payload: bytes) -> Iterator[tuple[int, str, str]]:
    """Yield validated local GlobalObjectIds without requiring sync observations."""
    prefix = _GLOBAL_OBJECT_ID_PREFIX.hex()
    for encoding, unit in (("binary", 1), ("ascii", 2), ("utf-16-le", 4)):
        marker = _GLOBAL_OBJECT_ID_PREFIX if encoding == "binary" else prefix.encode(encoding)
        flags = 0 if encoding == "binary" else re.IGNORECASE
        for match in re.finditer(re.escape(marker), payload, flags):
            start = match.start()
            header_end = start + 40 * unit
            if header_end > len(payload):
                continue
            try:
                header = (payload[start:header_end] if encoding == "binary"
                          else bytes.fromhex(payload[start:header_end].decode(encoding)))
                length = int.from_bytes(header[36:40], "little")
                end = header_end + length * unit
                if len(header) != 40 or end > len(payload):
                    continue
                value = (payload[start:end].hex() if encoding == "binary"
                         else payload[start:end].decode(encoding).lower())
            except ValueError:
                continue
            if decode_global_object_id(value) is not None:
                yield start, encoding, value


def decode_calendar_interval_candidate(payload: bytes, global_id_offset: int) -> tuple[datetime, datetime] | None:
    """Read the bounded timestamp layout adjacent to a validated GlobalObjectId."""
    from hxdecode.extract import decode_datetime_ticks

    if not 320 <= global_id_offset < len(payload):
        return None
    end = global_id_offset - 312
    start = global_id_offset - 288
    if (payload[end - 8:end] != bytes.fromhex("fe29ee9600000000")
            or payload[end + 8:end + 16] != bytes.fromhex("ff3f37f47528ca2b")
            or payload[start + 8:start + 16] != bytes(8)):
        return None
    begins = decode_datetime_ticks(int.from_bytes(payload[start:start + 8], "little"))
    finishes = decode_datetime_ticks(int.from_bytes(payload[end:end + 8], "little"))
    return (begins, finishes) if begins and finishes and begins < finishes else None
