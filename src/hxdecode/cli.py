"""Click-based CLI for hxdecode.

Entry point: ``hxdecode`` (registered via pyproject.toml console_scripts).

Commands
--------
- ``hxdecode info``          -- database statistics
- ``hxdecode mail``          -- list email records
- ``hxdecode mail show ID``  -- show one email in detail
- ``hxdecode records``       -- list raw records
- ``hxdecode search``        -- full-text search across records and blobs
"""

from __future__ import annotations

from collections import Counter
from itertools import islice
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any

import click

from hxdecode.blob import decode_prefix_one_102f0_reference, iter_blob_decodes
from hxdecode.blob_mail import decode_blob_header, meeting_message_class
from hxdecode.body import extract_unique_closed_html
from hxdecode.constants import PAGE_SIZE
from hxdecode.decompress import decode_store_record, slot_decode_failure
from hxdecode.extract import (
    extract_ascii_strings,
    extract_email_fields,
    extract_emails,
    extract_record_id,
    extract_display_time,
    extract_timestamps,
    extract_utf16le_strings,
    _TEXT_EMAIL_RE as _EMAIL_RE_TEXT,
)
from hxdecode.folder import FolderIndex
from hxdecode.formatters import (
    format_csv,
    format_json,
    format_record_detail,
    format_table,
)
from hxdecode.mixed import (
    MIXED_FORMAT, REPEATED_METADATA_ID_FORMATS, decode_folder_guid_tail, decode_mixed_header, has_small_metadata_slot_identity,
    iter_mixed_section_headers,
)
from hxdecode.parser import HxStoreFile, PageType, RawRecord
from hxdecode.profile import find_hxstore


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _resolve_path(path: str | None) -> Path:
    if path is not None:
        p = Path(path).expanduser().resolve()
        if not p.is_file():
            click.echo(f"Error: file not found: {p}", err=True)
            sys.exit(1)
        return p
    try:
        return find_hxstore()
    except (FileNotFoundError, ValueError) as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)


def _open_store(path: str | None) -> HxStoreFile:
    resolved = _resolve_path(path)
    try:
        return HxStoreFile(resolved)
    except Exception as exc:
        click.echo(f"Error opening {resolved}: {exc}", err=True)
        sys.exit(1)


def _output(records: list[dict[str, Any]], columns: list[str], fmt: str) -> None:
    if fmt == "json":
        click.echo(format_json(records))
    elif fmt == "csv":
        click.echo(format_csv(records, columns))
    else:
        click.echo(format_table(records, columns))


def _decompress_and_extract(store: HxStoreFile, rec: RawRecord) -> dict[str, Any]:
    """Decompress a RawRecord and extract all fields."""
    rec_id, decompressed, status = decode_store_record(store, rec)

    # Raw format type from compressed stream (correlates with record type)
    raw_fmt = 0
    if len(rec.raw_data) >= 12:
        raw_fmt = struct.unpack_from("<I", rec.raw_data, 8)[0]

    # Extract from decompressed data
    ascii_emails = extract_emails(decompressed)
    utf16 = extract_utf16le_strings(decompressed)
    timestamps = extract_timestamps(decompressed)

    # Also extract emails from UTF-16LE strings (module-level regex)
    all_emails: list[str] = list(ascii_emails)
    seen = set(e.lower() for e in all_emails)
    for s in utf16:
        for m in _EMAIL_RE_TEXT.finditer(s):
            addr = m.group().lower()
            if addr not in seen:
                seen.add(addr)
                all_emails.append(m.group())

    mixed = decode_mixed_header(rec_id, decompressed) if raw_fmt == MIXED_FORMAT else None
    is_email = "IPM.Note" in utf16 and (mixed is None or mixed.object_name in (None, "message_header"))

    # Use the centralised field extractor
    sender_email, sender_name, subject = extract_email_fields(utf16, raw_fmt)

    if not sender_email and all_emails:
        sender_email = all_emails[0]

    return {
        "record_id": rec_id,
        "format_type": raw_fmt,
        "is_email": is_email,
        "size_a": rec.slot_header.size_a,
        "size_b": rec.slot_header.size_b,
        "decompressed_size": len(decompressed),
        "decode_status": status,
        "sender_email": sender_email,
        "sender_name": sender_name,
        "subject": subject,
        "emails": all_emails,
        "utf16_strings": utf16,
        "timestamps": timestamps,
        "timestamp": extract_display_time(decompressed, utf16),
        "decompressed": decompressed,
        "raw_data": rec.raw_data,
    }


# ---------------------------------------------------------------------------
# CLI root
# ---------------------------------------------------------------------------

@click.group()
@click.version_option(package_name="hxdecode")
def cli() -> None:
    """Decode and inspect Microsoft Outlook for Mac HxStore.hxd files."""


# ---------------------------------------------------------------------------
# info
# ---------------------------------------------------------------------------

@cli.command("build-fingerprint")
def build_fingerprint() -> None:
    """Identify the installed decoder code without opening a store."""
    root = Path(__file__).resolve().parent
    digest = hashlib.sha256()
    for source in sorted(root.rglob("*.py")):
        digest.update(source.relative_to(root).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(source.read_bytes()).digest())
    click.echo(digest.hexdigest())


@cli.command()
@click.option("--path", default=None, type=click.Path(), help="Path to HxStore.hxd file.")
def info(path: str | None) -> None:
    """Show database statistics."""
    store = _open_store(path)

    click.echo(f"File:              {store.path}")
    click.echo(f"File size:         {store.file_size:,} bytes ({store.file_size / 1_048_576:.1f} MB)")
    click.echo(f"Total pages:       {store.num_pages:,}")
    click.echo(f"Page size:         {PAGE_SIZE} bytes")
    click.echo()
    click.echo(f"Primary store ID:  {store.primary_store_id.hex()}")
    click.echo(f"Secondary store ID:{store.secondary_store_id.hex()}")
    click.echo()

    page_stats = store.stats()
    click.echo(f"Data pages:        {page_stats['data']:,}")
    click.echo(f"Index pages:       {page_stats['index']:,}")
    click.echo(f"Blob pages:        {page_stats['blob']:,}")
    click.echo()

    record_count = 0
    type_counts: dict[int, int] = {}
    for rec in store.iter_data_records():
        record_count += 1
        if len(rec.raw_data) >= 12:
            ft = struct.unpack_from("<I", rec.raw_data, 8)[0]
            type_counts[ft] = type_counts.get(ft, 0) + 1

    click.echo(f"Data records:      {record_count:,}")
    if type_counts:
        click.echo("Record format types:")
        for ft, count in sorted(type_counts.items(), key=lambda x: -x[1]):
            click.echo(f"  0x{ft:04X} ({ft}): {count:,}")


# ---------------------------------------------------------------------------
# mail
# ---------------------------------------------------------------------------

@cli.group(invoke_without_command=True)
@click.option("--limit", "-n", default=50, show_default=True, help="Max records to display.")
@click.option(
    "--format", "fmt", type=click.Choice(["table", "json", "csv"]),
    default="table", show_default=True, help="Output format.",
)
@click.option(
    "--sort", "sort_order", type=click.Choice(["newest", "oldest", "none"]),
    default="newest", show_default=True, help="Sort by timestamp.",
)
@click.option("--folder", default=None, help="Filter by folder name (case-insensitive substring).")
@click.option(
    "--direction", type=click.Choice(["sent", "received"]),
    default=None, help="Filter by mail direction.",
)
@click.option("--path", default=None, type=click.Path(), help="Path to HxStore.hxd file.")
@click.pass_context
def mail(ctx: click.Context, limit: int, fmt: str, sort_order: str,
         folder: str | None, direction: str | None, path: str | None) -> None:
    """List email records with sender, subject, and date.

    Use --folder to filter by folder name (e.g. --folder inbox) or
    --direction to show only sent or received mail.
    """
    ctx.ensure_object(dict)
    ctx.obj["path"] = path

    if ctx.invoked_subcommand is not None:
        return

    store = _open_store(path)
    folder_index = FolderIndex(store)

    columns = ["record_id", "folder", "sender_email", "sender_name", "subject", "timestamp"]
    rows: list[dict[str, Any]] = []

    # When sorting, we need to scan all email records first, then limit.
    scan_limit = limit if sort_order == "none" else 0  # 0 = unlimited scan

    for rec in store.iter_data_records():
        if scan_limit and len(rows) >= scan_limit:
            break

        info = _decompress_and_extract(store, rec)

        # Exclude non-mail records even when they contain an embedded mail marker.
        if not info["is_email"]:
            continue

        # Resolve folder membership
        folder_name = folder_index.get_folder(info["decompressed"]) or ""
        info["folder"] = folder_name

        # Apply folder filter
        if folder and folder.lower() not in folder_name.lower():
            continue

        # Apply direction filter
        if direction:
            if not folder_name:
                continue
            is_sent = folder_name.lower().startswith("sent")
            if direction == "sent" and not is_sent:
                continue
            if direction == "received" and is_sent:
                continue

        rows.append(info)

    if not rows:
        click.echo("No email records found.")
        return

    # Sort by timestamp if requested
    if sort_order in ("newest", "oldest"):
        from datetime import datetime as _dt
        _epoch = _dt.min.replace(tzinfo=None)

        def _sort_key(row: dict[str, Any]) -> _dt:
            ts = row.get("timestamp")
            if ts is None:
                return _epoch
            # Strip tzinfo for comparison consistency
            return ts.replace(tzinfo=None) if hasattr(ts, "replace") else _epoch

        rows.sort(key=_sort_key, reverse=(sort_order == "newest"))

    # Apply limit after sorting
    if sort_order != "none" and len(rows) > limit:
        rows = rows[:limit]

    _output(rows, columns, fmt)
    click.echo(f"\n{len(rows)} email(s) shown.")


@cli.command("attachment-bytes")
@click.option("--profile", type=click.Path(path_type=Path), required=True)
@click.option("--relative-path", required=True)
@click.option("--size", type=click.IntRange(min=0), required=True)
@click.option("--file-version", type=(int, int, int))
def attachment_bytes(profile: Path, relative_path: str, size: int, file_version) -> None:
    """Write a verified cached attachment to binary standard output."""
    from hxdecode.attachment_file import attachment_file_version, open_cached_attachment

    try:
        with open_cached_attachment(profile, relative_path, size) as stream:
            before = attachment_file_version(stream)
            if file_version is not None and before != file_version:
                raise OSError("Attachment changed before the read.")
            output = click.get_binary_stream("stdout")
            remaining = size
            while remaining:
                chunk = stream.read(min(remaining, 64 * 1024))
                if not chunk:
                    raise OSError("Attachment ended early.")
                output.write(chunk)
                remaining -= len(chunk)
            if stream.read(1) or attachment_file_version(stream) != before:
                raise OSError("Attachment grew during the read.")
            output.flush()
    except (OSError, ValueError) as exc:
        raise click.ClickException("Cached attachment is missing or changed.") from exc


@cli.command("mixed-chain-jsonl")
@click.option("--path", type=click.Path(), required=True)
@click.option("--include-catalogs", is_flag=True, help="Include verified category-catalog references.")
@click.option("--include-category-pairs", is_flag=True, help="Include candidate local category pairs.")
@click.option("--include-category-folders", is_flag=True, help="Include typed folder frames on category candidates.")
def mixed_chain_jsonl(path: str, include_catalogs: bool, include_category_pairs: bool, include_category_folders: bool) -> None:
    """Export reciprocal mixed-record links for archive consumers."""
    from hxdecode.mixed_chain_export import iter_mixed_chain_member_links

    from hxdecode.omc_categories import read_omc_category_catalogs

    with _open_store(path) as store:
        categories = tuple(entry for _, entry in read_omc_category_catalogs(store.path.parent)) if include_category_pairs or include_category_folders else ()
        for link in iter_mixed_chain_member_links(
            store, include_catalogs=include_catalogs, categories=categories, include_category_folders=include_category_folders,
        ):
            click.echo(json.dumps(link))
    click.echo(json.dumps({"complete": True}))


@cli.command("attachment-witness-jsonl")
@click.option("--path", type=click.Path(), required=True)
def attachment_witness_jsonl(path: str) -> None:
    """Read attachment candidates from stdin and report corroborated physical IDs."""
    from hxdecode.attachment_witness_export import iter_attachment_witnesses

    try:
        with _open_store(path) as store:
            requests = (json.loads(line) for line in sys.stdin)
            for witness in iter_attachment_witnesses(store, requests):
                click.echo(json.dumps(witness))
        click.echo(json.dumps({"complete": True}))
    except (KeyError, TypeError, ValueError) as exc:
        raise click.ClickException("Invalid attachment witness input.") from exc


@cli.command("inline-witness-jsonl")
@click.option("--path", type=click.Path(), required=True)
def inline_witness_jsonl(path: str) -> None:
    """Report decoded inline paths and physical ownership fields from stdin requests."""
    from hxdecode.inline_witness_export import iter_inline_witnesses

    try:
        with _open_store(path) as store:
            for witness in iter_inline_witnesses(store, (json.loads(line) for line in sys.stdin)):
                click.echo(json.dumps(witness))
        click.echo(json.dumps({"complete": True}))
    except (KeyError, TypeError, ValueError) as exc:
        raise click.ClickException("Invalid inline attachment witness input.") from exc


@cli.command("mail-jsonl")
@click.option("--path", type=click.Path(), required=True)
@click.option("--include-inventory", is_flag=True, help="Include counts-only physical decoding metadata.")
@click.option("--include-compact-members", is_flag=True, help="Include verified compact member bodies.")
def mail_jsonl(path: str, include_inventory: bool, include_compact_members: bool) -> None:
    """Stream decoded slot-mail metadata and recoverable bodies as JSON lines."""
    from collections import defaultdict
    from dataclasses import asdict
    from datetime import datetime
    import re

    from hxdecode.attachment import (
        attachment_reference_evidence, iter_attachment_references, iter_blob_attachment_references, iter_local_attachment_files,
    )
    from hxdecode.blob_export import iter_overlap_body_evidence, iter_rich_blob_evidence, iter_typed_blob_evidence
    from hxdecode.body_export import build_body_index, recover_body_evidence
    from hxdecode.compact_export import iter_compact_copy_evidence
    from hxdecode.blob_mail import corroborate_blob_recipients, corroborate_mixed_header_rich_times, corroborate_slot_recipients, is_rich_meeting_slot
    from hxdecode.body import (
        BodyIndex, extract_body_preview, extract_html_body, extract_inline_image_sources, has_closed_html,
        html_to_text, iter_batch_mail_previews, iter_compact_folder_time_entries, message_id_candidates,
    )
    from hxdecode.extract import (
        decode_alternate_out_of_office, decode_out_of_office_fields, decode_rich_message_times,
        extract_dotnet_timestamp, suppress_identifier_subject,
    )
    from hxdecode.mixed import decode_mixed_message_times, decode_small_metadata_reference
    from hxdecode.local_mail_export import iter_local_mail_evidence, meeting_body_evidence
    from hxdecode.blob_body import (
        decode_blob_body_reference, decode_local_mail_message_id, decode_repeated_body_reference,
        decode_prefix_three_mail_sender,
        decode_prefix_two_bounded_slot_subject, decode_prefix_two_dual_id_subject,
        decode_prefix_two_mail_subject, decode_prefix_two_pre_id_subject,
    )
    from hxdecode.index_links import IndexTarget, iter_verified_index_links
    from hxdecode.cola_index import iter_index_nodes
    from hxdecode.physical_export import external_references, iter_external_body_artifacts, partial_slot_body
    from hxdecode.folder_export import iter_local_folder_objects, message_folder_pointer
    from hxdecode.folder_names import FolderNameIndex
    from hxdecode.omc_categories import read_omc_category_catalogs
    from hxdecode.quoted_export import decode_quote_evidence
    from hxdecode.sync_actions import iter_calendar_category_updates, iter_folder_message_observations
    from hxdecode.sync_calendar import decode_global_object_id, iter_appointment_observations, iter_calendar_catalog
    from hxdecode.sync_categories import audit_sync_category_fields, iter_master_categories, iter_sync_categories
    from hxdecode.sync_folders import SyncFolderIndex, is_diagnostic_token
    from hxdecode.sync_export import iter_attachment_evidence, iter_message_evidence
    from hxdecode.recipient_token_export import iter_token_recipient_evidence, select_slot_recipient_evidence

    with _open_store(path) as store:
        folders = FolderIndex(store)
        bodies = BodyIndex(store)
        sync = SyncFolderIndex(store.path.parent)
        sync_headers = list(sync.header_observations())
        sync_ids_by_display = defaultdict(set)
        for observed in sync_headers:
            if observed.metadata.internet_message_id:
                sync_ids_by_display[observed.display_time].add(observed.metadata.internet_message_id)
        click.echo(json.dumps({"kind": "schema", "version": 33}))
        catalog = list(sync.folder_catalog())
        names = FolderNameIndex(catalog)
        remote_ids = {bytes.fromhex(entry.folder_id) for entry in catalog
                      if re.fullmatch(r"[A-Fa-f0-9]{178}", entry.folder_id)}
        for local in iter_local_folder_objects(store, names, remote_ids):
            click.echo(json.dumps(local))
        for entry in catalog:
            recovered = names.resolve(entry.account_id, entry.folder_id) if not entry.name else None
            click.echo(json.dumps({
                "kind": "folder",
                "account_id": entry.account_id,
                "folder_id": entry.folder_id,
                "parent_id": entry.parent_id,
                "name": entry.name or (recovered[0] if recovered else None),
                "name_source": "sync" if entry.name else "hxstore" if recovered else None,
                "folder_type": entry.folder_type,
                "observed_at": entry.observed_at, "navigable": entry.navigable, "total_count": entry.total_count,
                "response_position": entry.response_position, "unread_count": entry.unread_count,
                "response_order_key": entry.response_order_key,
            }))
        for page in iter_folder_message_observations(store.path.parent):
            click.echo(json.dumps({
                "kind": "folder_page_item",
                "account_id": page.account_id,
                "item_id": page.item_id,
                "folder_id": page.folder_id,
                "observed_at": page.observed_at,
            }))
        profile = store.path.parent
        for evidence in iter_message_evidence(profile, sync):
            click.echo(json.dumps(evidence))
        for evidence in iter_attachment_evidence(profile, sync):
            click.echo(json.dumps(evidence))
        category_labels = defaultdict(set)
        for master in iter_master_categories(profile):
            category_labels[master.account_id, master.label].add(master.category_id)
            click.echo(json.dumps({
                "kind": "master_category", "account_id": master.account_id, "category_id": master.category_id,
                "name": master.label, "color_token": master.color, "name_is_redacted": is_diagnostic_token(master.label),
                "observed_at": master.observed_at, "id_is_redacted": master.id_is_redacted,
            }))
        for category in iter_sync_categories(profile):
            click.echo(json.dumps({"kind": "sync_category", **asdict(category)}))
        for catalog, category in read_omc_category_catalogs(profile):
            click.echo(json.dumps({
                "kind": "omc_category", "catalog_path": catalog, "category_id": category.category_id,
                "name": category.name, "color_code": category.color_code,
            }))
        audit = audit_sync_category_fields(profile)
        for document_type in ("request", "response"):
            for scope in ("mail", "mail_action", "calendar"):
                click.echo(json.dumps({
                    "kind": "category_field_coverage", "document_type": document_type, "scope": scope,
                    "documents_with_category_fields": audit[document_type, scope],
                    "documents_checked": audit[document_type, f"{scope}_documents"],
                    "named_property_fields": audit[document_type, f"{scope}_named_property_fields"],
                }))
        for calendar in iter_calendar_catalog(profile):
            click.echo(json.dumps({"kind": "calendar_catalog", **asdict(calendar)}))
        for update in iter_calendar_category_updates(profile, category_catalog=category_labels):
            record = asdict(update)
            record["category_names"] = json.dumps(update.category_names)
            click.echo(json.dumps({"kind": "calendar_category_update", **record}))
        date_fields = ("starts_at", "ends_at", "observed_at", "original_start", "created_at", "last_modified_at")
        for observation in iter_appointment_observations(profile, category_catalog=category_labels):
            record = asdict(observation)
            del record["participants"]
            for field in date_fields:
                value = record[field]
                record[field] = value.isoformat() if isinstance(value, datetime) else None
            if record["weekly_recurrence"] is not None:
                for field in ("start_date", "end_date"):
                    record["weekly_recurrence"][field] = record["weekly_recurrence"][field].isoformat()
            record["category_names"] = json.dumps(observation.category_names) if observation.category_names else None
            record["exceptional_properties"] = (json.dumps(observation.exceptional_properties)
                                                if observation.exceptional_properties else None)
            global_id = observation.global_object_id
            decoded = decode_global_object_id(global_id) if global_id else None
            record["decoded_global_object_id"] = ({
                "global_object_id": global_id.lower(), "clean_global_object_id": decoded[0],
                "exception_date": decoded[1].isoformat() if decoded[1] else None,
            } if decoded else None)
            click.echo(json.dumps({"kind": "calendar_observation", **record}))
        resolved_profile = profile.resolve()
        for reference in iter_attachment_references(store):
            click.echo(json.dumps(attachment_reference_evidence(reference, "record_slot", resolved_profile)))
        recipient_blob_evidence = []
        for blob in iter_blob_decodes(store):
            for reference in iter_blob_attachment_references(profile, blob):
                click.echo(json.dumps(attachment_reference_evidence(reference, "blob", resolved_profile)))
            if evidence := corroborate_blob_recipients(blob, sync):
                recipient_blob_evidence.append(evidence)
                click.echo(json.dumps({
                    "kind": "blob_reply_recipients", "source_offset": evidence.source_offset,
                    "account_id": evidence.account_id, "item_id": evidence.item_id,
                    "addresses": sorted({recipient.address.casefold() for recipient in evidence.recipients}),
                    "expected_count": evidence.expected_count,
                    "recipients": [
                        {"kind": r.kind, "name": r.name, "address": r.address.casefold()}
                        for r in sorted(set(evidence.recipients), key=lambda r: (r.kind, r.address.casefold(), r.name))
                    ],
                }))
        for file in iter_local_attachment_files(profile):
            click.echo(json.dumps({
                "kind": "local_attachment", "relative_path": file.relative_path, "local_size_bytes": file.size,
                "modified_at": file.modified_at, "created_at": file.created_at,
                "inode": file.inode, "modified_ns": file.modified_ns, "changed_ns": file.changed_ns,
            }))
        blob_bodies, indexed_body_offsets, rich_body_offsets = build_body_index(store)
        count = 0
        slot_targets = []
        compact_entries = []
        slot_ids = set()
        slot_message_ids = set()
        recipient_slot_candidates = []
        for record in store.iter_data_records():
            info = _decompress_and_extract(store, record)
            record_id = info["record_id"]
            if len(record.raw_data) >= 12:
                slot_ids.add(record_id)
                slot_targets.append(IndexTarget(record.slot_header.file_offset, "record_slot", record.slot_header.size_a,
                                                record_id or None))
            strings = info["utf16_strings"]
            payload = info["decompressed"]
            record_format = info["format_type"]
            complete = info["decode_status"] in ("declared_length", "recovered_slot_tail")
            if complete and (recipient_witness := corroborate_slot_recipients(
                record.slot_header.file_offset, record_format, payload, sync,
            )):
                recipient_slot_candidates.append(recipient_witness)
            failure, remaining = slot_decode_failure(record) if info["decode_status"] == "length_mismatch" else (None, None)
            metadata_prefix = (
                record_format == 0x0190 and info["decode_status"] == "length_mismatch"
                and (failure, remaining) == ("input_exhausted", 0)
                and max(0, info["size_b"] - 8) - len(payload) in (4, 7)
            )
            reference = (decode_small_metadata_reference(record_id, payload)
                         if record_format in REPEATED_METADATA_ID_FORMATS and (complete or metadata_prefix) else None)
            if include_inventory:
                mixed = decode_mixed_header(record_id, payload) if record_format == MIXED_FORMAT else None
                click.echo(json.dumps({
                    "kind": "physical_inventory", "source_kind": "record_slot",
                    "source_offset": record.slot_header.file_offset,
                    "record_id": record_id or None, "record_format": record_format if len(record.raw_data) >= 12 else None,
                    "object_type": mixed.object_type if mixed else None,
                    "decode_status": info["decode_status"], "complete": complete,
                    "compressed_bytes": info["size_a"], "declared_bytes": max(0, info["size_b"] - 8),
                    "decoded_bytes": len(payload), "metadata_reference_id": reference, "failure_reason": failure, "compressed_bytes_remaining": remaining,
                }))
                if record_format == 0x102F0 and len(payload) >= 135:
                    root = struct.unpack_from("<I", payload, 67)[0]
                    target = decode_prefix_one_102f0_reference(payload, record_id, root)
                    if target:
                        click.echo(json.dumps({
                            "kind": "slot_102f0_reference", "source_offset": record.slot_header.file_offset,
                            "local_record_id": record_id, "account_root_id": root, "target_record_id": target,
                        }))
            if record_id:
                click.echo(json.dumps({
                    "kind": "physical_record_identity", "source_kind": "record_slot",
                    "source_offset": record.slot_header.file_offset, "record_id": record_id,
                    "complete": complete, "metadata_reference_id": reference, "record_format": record_format,
                }))
            clipped_compact = (
                include_compact_members and record_format == 0x108F1 and (failure, remaining) == ("truncated_offset", 1)
                and info["size_b"] - 8 - len(payload) == 17
            )
            if complete or clipped_compact:
                for entry, clock, root, folder, header_ref, body_ref in iter_compact_folder_time_entries(
                    record_format, payload, record_id=record_id,
                ):
                    compact_entry = {
                        "kind": "compact_folder_time_entry", "source_offset": record.slot_header.file_offset,
                        "entry_offset": entry, "local_record_id": record_id, "record_format": record_format,
                        "timestamp_utc": clock.isoformat(), "account_root_id": root, "local_folder_id": folder,
                        "header_record_ref": header_ref, "body_record_ref": body_ref,
                    }
                    compact_entries.append(compact_entry)
                    click.echo(json.dumps(compact_entry))
            exhausted_meeting = (failure, remaining) == ("input_exhausted", 0)
            if (complete or exhausted_meeting) and payload.startswith(b"\x05\0\0\0"):
                meeting = meeting_body_evidence(sync, "record_slot", record.slot_header.file_offset, record_id,
                                                record_format, record.raw_data, payload)
                if meeting and (complete or meeting["local_envelope"]):
                    if exhausted_meeting:
                        meeting.update(decode_failure_reason=failure, decoded_payload_bytes=len(payload),
                                       declared_payload_bytes=max(0, info["size_b"] - 8))
                    click.echo(json.dumps(meeting))
            if info["decode_status"] in ("declared_length", "recovered_slot_tail"):
                for batch in iter_batch_mail_previews(record_format, payload):
                    anchor = batch.bracketed_time_offset
                    pointer = message_folder_pointer(record_id, payload[anchor - 8:], record_format) if anchor and anchor >= 8 else None
                    click.echo(json.dumps({
                        "kind": "batch_mail_preview", "source_offset": record.slot_header.file_offset,
                        "message_id": batch.message_id, "preview": batch.preview, "subject": batch.subject,
                        "sender_address": batch.sender_address, "sender_name": batch.sender_name,
                        "member_offset": batch.offset, "folder_pointer": pointer,
                    }))
            header = decode_mixed_header(record_id, payload) if record_format == MIXED_FORMAT else None
            if info["decode_status"] == "length_mismatch":
                evidence = partial_slot_body(record, info, failure,
                                             has_typed_meeting=not header or header.object_name == "message_header")
                if evidence:
                    click.echo(json.dumps(evidence))
            for evidence in external_references(resolved_profile, "record_slot", record.slot_header.file_offset, payload, strings):
                click.echo(json.dumps(evidence))
            if header and header.object_name not in (None, "message_header"):
                continue
            subtype = meeting_message_class(strings)
            ordinary_mail = info["is_email"]
            if not ordinary_mail and not (
                subtype and (header and header.object_name == "message_header"
                             or is_rich_meeting_slot(record_format, payload, strings))
            ):
                continue
            inline = extract_html_body(payload)
            if info["decode_status"] == "length_mismatch" and strings == ["IPM.Note"] and not inline:
                continue
            timestamp = extract_dotnet_timestamp(payload)
            identities = sorted(message_id_candidates(strings))
            times = (decode_mixed_message_times(record_id, payload) if record_format == MIXED_FORMAT
                     else decode_rich_message_times(record_format, payload))
            observation = sync.resolve(identities, timestamp)
            if observation is None and times:
                observation = sync.resolve_with_message_times(identities, times.sent_at, times.received_at, timestamp)
            if not ordinary_mail and observation is None:
                continue
            if observation is None and times is None and record_format == MIXED_FORMAT:
                alternative = corroborate_mixed_header_rich_times(record_id, payload, identities, sync)
                if alternative:
                    observation, times = alternative
            auto_reply = (decode_out_of_office_fields(strings, record_format, payload)
                          or decode_alternate_out_of_office(strings, record_format, payload))
            if auto_reply:
                subtype = "IPM.Note.Rules.OofTemplate.Microsoft"
                identities, observation, times = [], None, None
                timestamp, inline = auto_reply.display_time, None
            slot_message_ids.update(identities)
            state = sync.data_observation(observation) if observation else None
            metadata = observation.metadata if observation else None
            mail_strings = ["IPM.Note" if value == subtype else value for value in strings] if subtype else strings
            sender, sender_name, subject = extract_email_fields(mail_strings, record_format)
            if metadata and metadata.from_address:
                sender_name = metadata.from_name or (sender_name if sender.casefold() == metadata.from_address.casefold() else "")
                sender = metadata.from_address
            if subject:
                subject = suppress_identifier_subject(
                    mail_strings, subject, metadata.internet_message_id if metadata else None,
                    state.network_message_id if state else None,
                ) or (metadata.subject if metadata else None)
            body = bodies.get_body(record_id) if not inline else None
            repeated_pointer = decode_repeated_body_reference(record_id, payload) if complete and header else None
            if repeated_pointer and not inline and not auto_reply and (not body or body.source == "preview"):
                primary = (metadata.internet_message_id if metadata else
                           decode_local_mail_message_id(strings, allow_adjacent_pair=True))
                if primary and primary in identities:
                    body = bodies.get_referenced_slot_body(repeated_pointer, primary) or body
                if (not body or body.source == "preview") and repeated_pointer not in rich_body_offsets:
                    preview = body.text if body else extract_body_preview(mail_strings, record_format)
                    corroborated_ids = frozenset()
                    if header.object_name == "message_header":
                        corroborated_ids = frozenset(
                            set(identities) & sync_ids_by_display.get(timestamp, set())
                        )
                    body = bodies.get_timed_referenced_slot_body(
                        repeated_pointer, timestamp, times, preview, primary, corroborated_ids=corroborated_ids,
                    ) or body
            html = inline or (body.html if body is not None else None)
            text = html_to_text(inline) if inline else (body.text if body else extract_body_preview(mail_strings, record_format))
            body_source = "inline" if inline else body.source if body else "preview" if text else None
            if auto_reply:
                sender, sender_name, text = auto_reply.sender_address, auto_reply.sender_name, auto_reply.preview
                subject = auto_reply.topic
                if not subject.casefold().startswith("automatic reply:"):
                    subject = f"Automatic reply: {subject}"
                html, body, body_source = None, None, "preview"
            closed_body = bool(html and has_closed_html(html))
            quote_evidence = (decode_quote_evidence(html, text, state.full_body_fragment_bounds if state else ())
                              if closed_body else None)
            mail = {
                "kind": "mail",
                "automatic_reply_recipient": auto_reply.recipient_address.casefold() if auto_reply else None,
                "source_kind": "record_slot",
                "source_offset": record.slot_header.file_offset,
                "source_sha256": hashlib.sha256(record.raw_data).hexdigest(),
                "record_id": record_id,
                "record_format": info["format_type"],
                "message_class": subtype or "IPM.Note",
                "folder": folders.get_folder(payload),
                "folder_pointer": message_folder_pointer(record_id, payload, record_format),
                "physical_header_root_id": (
                    header.account_root_id if complete and header and header.object_name == "message_header" else None
                ),
                "sender_address": sender,
                "sender_name": sender_name,
                "subject": subject,
                "display_time": timestamp.isoformat() if timestamp else None,
                "body_text": text,
                "body_html": html,
                "body_closed_html": closed_body,
                "quote_evidence": quote_evidence,
                "body_source": body_source,
                "body_source_file": body.source_file if body else None,
                "body_source_record_id": record_id if inline or auto_reply else (body.record_id if body else None),
                "body_sync_message_id": body.sync_identity if body else None,
                "body_source_slot_offset": body.source_offset if body and body.source in ("sibling", "messagedata", "timed_referenced_slot", "sync_display_referenced_slot") else None,
                "body_record_pointer": decode_blob_body_reference(record_id, payload) if header else None,
                "repeated_body_record_pointer": repeated_pointer,
                "local_primary_message_id": decode_local_mail_message_id(strings, allow_adjacent_pair=True) if complete else None,
                "inline_image_sources": extract_inline_image_sources(html) if html else {},
                "internet_message_id": metadata.internet_message_id if metadata else None,
                "message_id_candidates": identities,
                "decode_failure_reason": failure,
                "declared_payload_bytes": max(0, info["size_b"] - 8),
                "decoded_payload_bytes": len(payload),
                "local_sent_at": times.sent_at.isoformat() if times else None,
                "local_received_at": times.received_at.isoformat() if times else None,
                "observed_sent_at": metadata.sent_at.isoformat() if metadata and metadata.sent_at else None,
                "folder_observation": {
                    "account_id": observation.account_id,
                    "item_id": observation.item_id,
                    "folder_id": observation.folder_id,
                    "name": observation.folder_name,
                    "observed_at": observation.observed_at,
                } if observation is not None else None,
            }
            if (complete and record_format == 0x03B0 and not subtype and not sender and mail["folder_pointer"]
                    and times and times.sent_at and times.received_at):
                primary = mail["internet_message_id"] or mail["local_primary_message_id"]
                if primary and (witness := decode_prefix_three_mail_sender(payload, primary)):
                    mail["slot_sender_evidence"] = {
                        **mail["folder_pointer"], "message_id": primary,
                        "sent_at": times.sent_at.isoformat(), "received_at": times.received_at.isoformat(),
                        "sender_address": witness[0], "sender_name": witness[1],
                    }
            if (record_format == 0x02B0 and body_source == "inline" and mail["folder_pointer"]
                    and times and times.sent_at and times.received_at):
                message_id = mail["internet_message_id"] or mail["local_primary_message_id"]
                network_id = state.network_message_id if state else None
                title = None
                needs_blob = False
                if complete and message_id:
                    title = (decode_prefix_two_mail_subject(payload, message_id, strings=strings, network_id=network_id)
                             or decode_prefix_two_dual_id_subject(payload, message_id, network_id, strings=strings))
                    needs_blob = title is None
                    title = title or decode_prefix_two_pre_id_subject(payload, message_id, network_id, strings=strings)
                elif ((failure, remaining) == ("truncated_offset", 1)
                      and mail["declared_payload_bytes"] - len(payload) == 17 and closed_body
                      and metadata and metadata.internet_message_id and network_id
                      and (metadata.sent_at, metadata.received_at) == (times.sent_at, times.received_at)):
                    title = decode_prefix_two_bounded_slot_subject(
                        payload, metadata.internet_message_id, network_id, strings=strings,
                    )
                if title:
                    mail["slot_subject_evidence"] = {
                        **mail["folder_pointer"],
                        "sent_at": times.sent_at.isoformat(), "received_at": times.received_at.isoformat(),
                        "internet_message_id": message_id, "network_message_id": network_id, "subject": title,
                        "needs_blob": needs_blob,
                    }
            click.echo(json.dumps(mail))
            if evidence := recover_body_evidence(
                blob_bodies, profile, mail, identities, indexed_offsets=indexed_body_offsets,
                rich_offsets=rich_body_offsets, observation=observation, state=state, local_times=times,
            ):
                click.echo(json.dumps(evidence))
            count += 1
        recipient_slot_evidence = list(select_slot_recipient_evidence(recipient_slot_candidates, recipient_blob_evidence))
        for entry in recipient_slot_evidence:
            for recipient in entry.recipients:
                click.echo(json.dumps({
                    "kind": "sync_reply_recipient", "account_id": entry.account_id, "item_id": entry.item_id,
                    "address": recipient.address.casefold(), "recipient_evidence": "rich_slot",
                    "recipients": [{"kind": recipient.kind, "name": recipient.name, "address": recipient.address}],
                }))
        for recovered in iter_token_recipient_evidence(sync, recipient_blob_evidence + recipient_slot_evidence):
            click.echo(json.dumps(recovered))
        for link in iter_verified_index_links(iter_index_nodes(store), slot_targets):
            if link.verification == "address_size_and_record_id":
                click.echo(json.dumps({
                    "kind": "verified_slot_index_link", "source_offset": link.target.file_offset,
                }))
        for message in iter_typed_blob_evidence(
            store, sync, slot_ids, slot_message_ids, blob_bodies,
            indexed_body_offsets=indexed_body_offsets, rich_body_offsets=rich_body_offsets,
        ):
            click.echo(json.dumps(message))
        for artifact in iter_external_body_artifacts(resolved_profile):
            click.echo(json.dumps(artifact))
        for evidence in iter_local_mail_evidence(store, sync, include_inventory=include_inventory):
            click.echo(json.dumps(evidence))
        for evidence in iter_rich_blob_evidence(store, sync, slot_targets, slot_ids, slot_message_ids):
            click.echo(json.dumps(evidence))
        for evidence in iter_overlap_body_evidence(store, sync, slot_targets, include_inventory=include_inventory):
            click.echo(json.dumps(evidence))
        for evidence in iter_compact_copy_evidence(
            store, compact_entries, slot_targets, include_member_bodies=include_compact_members,
            sync_headers=sync_headers if include_compact_members else (),
        ):
            click.echo(json.dumps(evidence))
        click.echo(json.dumps({"kind": "complete", "count": count}))


@mail.command("show")
@click.argument("record_id", type=int)
@click.option("--hex", "show_hex", is_flag=True, help="Show hex dump of decompressed data.")
@click.option("--path", default=None, type=click.Path(), help="Path to HxStore.hxd file.")
def mail_show(record_id: int, show_hex: bool, path: str | None) -> None:
    """Show full detail of a single record by ID."""
    store = _open_store(path)
    folder_index = FolderIndex(store)

    for rec in store.iter_data_records():
        rid = extract_record_id(rec.raw_data)
        if rid == record_id:
            info = _decompress_and_extract(store, rec)
            info["folder"] = folder_index.get_folder(info["decompressed"]) or ""
            # Remove large binary fields from detail view unless hex requested
            detail = {k: v for k, v in info.items() if k not in ("decompressed", "raw_data")}
            detail["emails"] = ", ".join(info["emails"])
            detail["utf16_strings"] = info["utf16_strings"][:20]
            detail["timestamps"] = [str(t) for t in info["timestamps"][:10]]

            if show_hex:
                detail["raw_data"] = info["decompressed"]

            click.echo(format_record_detail(detail, show_hex=show_hex))
            return

    click.echo(f"Record {record_id} not found.", err=True)
    sys.exit(1)


@mail.command("body")
@click.argument("record_id", type=int)
@click.option("--html", "show_html", is_flag=True, help="Show raw HTML instead of plain text.")
@click.option("--path", default=None, type=click.Path(), help="Path to HxStore.hxd file.")
def mail_body(record_id: int, show_html: bool, path: str | None) -> None:
    """Extract and display the email body for a record."""
    from hxdecode.body import BodyIndex

    store = _open_store(path)
    index = BodyIndex(store)
    body = index.get_body(record_id)

    if body is None:
        click.echo(f"No body found for record {record_id}.", err=True)
        sys.exit(1)

    click.echo(f"Record: {record_id}")
    click.echo(f"Source: {body.source}")
    if body.source == "sibling":
        click.echo(f"Body from record: {body.record_id}")
    click.echo("---")

    if show_html and body.html:
        click.echo(body.html)
    else:
        click.echo(body.text)


@cli.command("category-pair-delta")
@click.argument("before", type=click.Path(exists=True, dir_okay=False))
@click.argument("after", type=click.Path(exists=True, dir_okay=False))
def category_pair_delta(before: str, after: str) -> None:
    """Compare category candidate counts across two copied HxStore snapshots."""
    from hxdecode.category_delta import audit_category_pair_delta

    with _open_store(before) as original, _open_store(after) as updated:
        for label, count in sorted(audit_category_pair_delta(original, updated).items()):
            click.echo(f"{label}: {count}")


@cli.command()
@click.option("--path", type=click.Path(), default=None, help="Path to HxStore.hxd file.")
@click.option("--objects", is_flag=True, help="Also count typed slot and blob objects and sections.")
@click.option("--sync-categories", is_flag=True, help="Count category fields in typed local sync documents.")
@click.option("--binary-categories", is_flag=True, help="Count catalog ID words and pairs in decoded records.")
@click.option("--blob-copies", is_flag=True, help="Compare incomplete blob prefixes against complete physical copies.")
@click.option("--category-mailbox-context", is_flag=True, help="Count initialization mailbox GUID evidence on category candidates.")
def audit(path: str | None, objects: bool, sync_categories: bool, binary_categories: bool, blob_copies: bool,
          category_mailbox_context: bool) -> None:
    """Print aggregate decode counts without displaying mailbox contents."""
    with _open_store(path) as store:
        totals: Counter[str] = Counter()
        failures: Counter[str] = Counter()
        object_counts: Counter[str] = Counter()

        def count_object(source, record_id, payload, header, *, include_incomplete=False):
            if header is None:
                return
            name = header.object_name or "unclassified"
            object_counts[f"{source}_object_0x{header.object_type:04x}_{name}"] += 1
            for section in iter_mixed_section_headers(record_id, payload, include_incomplete=include_incomplete):
                kind = "partial_section" if len(section.payload(payload)) < section.declared_length else "section"
                object_counts[f"{source}_{kind}_0x{section.subtype:04x}_0x{section.object_type:04x}"] += 1

        for record in store.iter_data_records():
            record_id, decoded, status = decode_store_record(store, record)
            if objects:
                if len(record.raw_data) < 12:
                    object_counts[f"slot_format_unavailable_{status}"] += 1
                else:
                    record_format = struct.unpack_from("<I", record.raw_data, 8)[0]
                    object_counts[f"slot_format_0x{record_format:08x}_{status}"] += 1
                    if record_format in REPEATED_METADATA_ID_FORMATS:
                        identity = has_small_metadata_slot_identity(record_id, decoded)
                        object_counts[f"slot_0x{record_format:04x}_self_id_{'verified' if identity else 'unverified'}"] += 1
                    if record_format == MIXED_FORMAT:
                        header = decode_mixed_header(record_id, decoded)
                        if header is None:
                            object_counts[f"slot_mixed_header_unrecognized_{status}"] += 1
                        count_object("slot", record_id, decoded, header, include_incomplete=status == "length_mismatch")
            totals["record_slots"] += 1
            totals[status] += 1
            if status == "length_mismatch":
                reason, _ = slot_decode_failure(record)
                failures[reason] += 1
                if objects and len(record.raw_data) >= 12:
                    gap = max(0, record.slot_header.size_b - 8) - len(decoded)
                    object_counts[f"slot_format_0x{record_format:08x}_failure_{reason}_gap_{gap}"] += 1
            if "IPM.Note" in extract_utf16le_strings(decoded):
                totals["mail_marker_records"] += 1
                totals["mail_" + status] += 1
                if objects and status == "length_mismatch" and len(record.raw_data) >= 12:
                    object_counts[f"mail_slot_format_0x{record_format:08x}_failure_{reason}_gap_{gap}"] += 1
        for label in (
            "record_slots", "declared_length", "recovered_slot_tail", "length_mismatch",
            "mail_marker_records", "mail_declared_length", "mail_recovered_slot_tail",
            "mail_length_mismatch",
        ):
            click.echo(f"{label}: {totals[label]}")
        for reason, count in sorted(failures.items()):
            click.echo(f"slot_failure_{reason}: {count}")
        if objects:
            from hxdecode.blob import decode_prefix_one_record_id, decode_repeated_blob_record_id, read_indexed_blob_payload

            for blob in iter_blob_decodes(store):
                object_counts[f"blob_status_{blob.status}"] += 1
                if blob.status == "overlaps_non_blob":
                    payload = read_indexed_blob_payload(store, blob.offset, blob.compressed_size + 40)
                    if payload is not None:
                        object_counts["blob_overlap_with_bounded_payload"] += 1
                        if decode_prefix_one_record_id(payload) or decode_repeated_blob_record_id(payload):
                            object_counts["blob_overlap_with_bounded_record_id"] += 1
                        if extract_unique_closed_html(payload):
                            object_counts["blob_overlap_with_bounded_closed_html"] += 1
                if blob.failure_reason:
                    object_counts[f"blob_failure_{blob.failure_reason}"] += 1
                if blob.prefix_record_id is not None:
                    object_counts["blob_failure_with_prefix_record_id"] += 1
                if blob.decoded_prefix:
                    strings = extract_utf16le_strings(blob.decoded_prefix)
                    if "IPM.Note" in strings or meeting_message_class(strings):
                        object_counts["blob_failure_with_mail_class"] += 1
                    if extract_unique_closed_html(blob.decoded_prefix):
                        object_counts["blob_failure_with_closed_html"] += 1
                if blob.status == "decoded" and blob.payload and decode_folder_guid_tail(blob.payload):
                    object_counts["blob_folder_guid_tail_layout"] += 1
                parsed = decode_blob_header(blob)
                if parsed:
                    record_id, header = parsed
                    count_object("blob", record_id, blob.payload, header)
            for label in (
                "blob_overlap_with_bounded_payload",
                "blob_overlap_with_bounded_record_id",
                "blob_overlap_with_bounded_closed_html",
            ):
                object_counts.setdefault(label, 0)
            for label, count in sorted(object_counts.items()):
                click.echo(f"{label}: {count}")
        if blob_copies:
            from hxdecode.blob_copy_audit import audit_incomplete_blob_copies

            for label, count in sorted(audit_incomplete_blob_copies(store).items()):
                click.echo(f"blob_copy_{label}: {count}")
        if category_mailbox_context:
            from hxdecode.mixed_chain_export import audit_category_mailbox_context

            for label, count in sorted(audit_category_mailbox_context(store).items()):
                click.echo(f"category_mailbox_{label}: {count}")
        if binary_categories:
            from hxdecode.blob import decode_prefix_one_record_id, decode_repeated_blob_record_id
            from hxdecode.omc_categories import audit_omc_category_tokens, read_omc_category_catalogs

            def category_payloads():
                for record in store.iter_data_records():
                    record_id, payload, status = decode_store_record(store, record)
                    if status in ("declared_length", "recovered_slot_tail"):
                        yield "slot", record_id, payload
                for blob in iter_blob_decodes(store):
                    if blob.status == "decoded" and blob.payload is not None:
                        record_id = (decode_repeated_blob_record_id(blob.payload)
                                     or decode_prefix_one_record_id(blob.payload))
                        yield "blob", record_id, blob.payload

            counts = audit_omc_category_tokens(
                category_payloads(), (entry for _, entry in read_omc_category_catalogs(store.path.parent)),
            )
            for scope in ("slot", "blob"):
                for metric in (
                    "payloads", "id_word", "id_pair", "pair_observations", "pairs_with_mailbox_guid",
                    "distinct_pair_record_ids", "pair_payloads_without_record_id",
                    "pair_payloads_with_catalog", "pairs_in_catalog_entries",
                    "pairs_outside_catalog_entries", "noncatalog_pairs_with_mailbox_guid",
                    "distinct_noncatalog_category_ids", "noncatalog_pairs_in_repeated_id_context",
                ):
                    click.echo(f"binary_category_{scope}_{metric}: {counts[scope, metric]}")
            click.echo(f"binary_category_distinct_pair_record_ids: {counts['all', 'distinct_pair_record_ids']}")
        if sync_categories:
            from hxdecode.sync_categories import audit_sync_category_fields, iter_master_categories

            counts = audit_sync_category_fields(store.path.parent)
            master_entries = list(iter_master_categories(store.path.parent))
            click.echo(f"sync_master_category_entries: {len(master_entries)}")
            click.echo(f"sync_master_category_redacted_ids: {sum(entry.id_is_redacted for entry in master_entries)}")
            for direction in ("request", "response"):
                for scope in (
                    "capture_files", "unparsed_captures", "unparsed_mail_operation_captures",
                    "parsed_documents", "mail_documents", "mail", "mail_action_documents",
                    "mail_action", "mail_adjacent_category_documents",
                    "calendar_documents", "calendar", "other",
                ):
                    click.echo(f"sync_category_{direction}_{scope}: {counts[direction, scope]}")


# ---------------------------------------------------------------------------
# folders
# ---------------------------------------------------------------------------


@cli.command()
@click.option("--path", default=None, type=click.Path(), help="Path to HxStore.hxd file.")
@click.option(
    "--format", "fmt", type=click.Choice(["table", "json", "csv"]),
    default="table", show_default=True, help="Output format.",
)
def folders(path: str | None, fmt: str) -> None:
    """List all mail folders found in the database."""
    store = _open_store(path)
    folder_index = FolderIndex(store)

    if not folder_index.folders:
        click.echo("No folders found.")
        return

    # Count emails per folder
    folder_counts: Counter[str] = Counter()
    for rec in store.iter_data_records():
        info = _decompress_and_extract(store, rec)
        if not info["is_email"]:
            continue
        name = folder_index.get_folder(info["decompressed"])
        if name:
            folder_counts[name] += 1

    columns = ["folder", "emails"]
    rows = [
        {"folder": name, "emails": folder_counts.get(name, 0)}
        for _ref, name in sorted(folder_index.folders.items(), key=lambda x: -folder_counts.get(x[1], 0))
    ]
    # Deduplicate folder names (multiple refs can map to same name)
    seen: set[str] = set()
    deduped: list[dict[str, Any]] = []
    for r in rows:
        if r["folder"] not in seen:
            seen.add(r["folder"])
            deduped.append(r)

    _output(deduped, columns, fmt)
    click.echo(f"\n{len(deduped)} folder(s) found.")


# ---------------------------------------------------------------------------
# records
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--limit", "-n", default=20, show_default=True, help="Max records to display.")
@click.option(
    "--format", "fmt", type=click.Choice(["table", "json", "csv"]),
    default="table", show_default=True, help="Output format.",
)
@click.option("--path", default=None, type=click.Path(), help="Path to HxStore.hxd file.")
def records(limit: int, fmt: str, path: str | None) -> None:
    """List raw data records with IDs, sizes, and format types."""
    store = _open_store(path)

    columns = ["record_id", "format_type", "size_a", "size_b", "decompressed_size", "emails", "subject"]
    rows: list[dict[str, Any]] = []

    for rec in store.iter_data_records():
        if len(rows) >= limit:
            break

        info = _decompress_and_extract(store, rec)
        rows.append({
            "record_id": info["record_id"],
            "format_type": f"0x{info['format_type']:04X}",
            "size_a": info["size_a"],
            "size_b": info["size_b"],
            "decompressed_size": info["decompressed_size"],
            "emails": ", ".join(info["emails"][:2]),
            "subject": info["subject"][:60],
        })

    if not rows:
        click.echo("No records found.")
        return

    _output(rows, columns, fmt)
    click.echo(f"\n{len(rows)} record(s) shown.")


# ---------------------------------------------------------------------------
# search
# ---------------------------------------------------------------------------

@cli.command()
@click.argument("query")
@click.option("--path", default=None, type=click.Path(), help="Path to HxStore.hxd file.")
def search(query: str, path: str | None) -> None:
    """Search for a string across all decompressed records (UTF-8 + UTF-16LE)."""
    store = _open_store(path)

    query_utf8 = query.encode("utf-8")
    query_utf16 = query.encode("utf-16-le")

    click.echo(f'Searching for "{query}" ...')
    click.echo()

    found = 0
    for rec in store.iter_data_records():
        _, decompressed, _ = decode_store_record(store, rec)

        if query_utf8 in decompressed or query_utf16 in decompressed:
            info = _decompress_and_extract(store, rec)

            click.echo(f"Record {info['record_id']} (format=0x{info['format_type']:04X}):")
            if info["sender_email"]:
                click.echo(f"  From: {info['sender_name']} <{info['sender_email']}>")
            if info["subject"]:
                click.echo(f"  Subject: {info['subject']}")
            if info["timestamp"]:
                click.echo(f"  Date: {info['timestamp']}")
            click.echo(f"  size: {info['size_a']} -> {info['decompressed_size']} bytes")
            click.echo()
            found += 1

    # Also search blob pages
    blob_found = 0
    for page_num, ptype in store.iter_pages(PageType.BLOB):
        page_data = store.page_data(page_num)
        if query_utf8 in page_data or query_utf16 in page_data:
            blob_found += 1

    click.echo(f"{found} record(s) matched in data records.")
    if blob_found:
        click.echo(f"{blob_found} blob page(s) also contain the search term.")


# ---------------------------------------------------------------------------
# blob-search
# ---------------------------------------------------------------------------

@cli.command("blob-search")
@click.argument("query")
@click.option("--path", default=None, type=click.Path(), help="Path to HxStore.hxd file.")
def blob_search(query: str, path: str | None) -> None:
    """Search blob pages for text (HTML email bodies, attachments)."""
    store = _open_store(path)

    query_utf8 = query.encode("utf-8")
    query_utf16 = query.encode("utf-16-le")

    click.echo(f'Searching blob pages for "{query}" ...')
    click.echo()

    found = 0
    for page_num, _ in store.iter_pages(PageType.BLOB):
        page_data = store.page_data(page_num)
        if query_utf8 in page_data or query_utf16 in page_data:
            # Try to extract surrounding context
            for encoding, label in [(query_utf8, "UTF-8"), (query_utf16, "UTF-16LE")]:
                idx = page_data.find(encoding)
                if idx >= 0:
                    # Show context around the match
                    start = max(0, idx - 40)
                    end = min(len(page_data), idx + len(encoding) + 80)
                    context = page_data[start:end]
                    # Try to decode as text
                    try:
                        if label == "UTF-16LE":
                            text = context.decode("utf-16-le", errors="replace")
                        else:
                            text = context.decode("utf-8", errors="replace")
                    except Exception:
                        text = repr(context[:60])
                    click.echo(f"  Page {page_num} ({label}): ...{text[:120]}...")
                    found += 1
                    break

    click.echo(f"\n{found} blob page(s) matched.")


# ---------------------------------------------------------------------------
# attachments
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--limit", "-n", default=50, show_default=True, help="Max records to display.")
@click.option(
    "--format", "fmt", type=click.Choice(["table", "json", "csv"]),
    default="table", show_default=True, help="Output format.",
)
@click.option("--path", default=None, type=click.Path(), help="Path to HxStore.hxd file.")
def attachments(limit: int, fmt: str, path: str | None) -> None:
    """List email attachments with filenames and disk paths."""
    store = _open_store(path)

    from hxdecode.attachment import iter_attachment_references

    columns = ["record_id", "filename", "disk_path", "exists", "size", "sender_email"]
    rows = [
        {
            "record_id": item.record_id,
            "filename": item.filename,
            "disk_path": str(item.disk_path),
            "exists": "yes" if item.size is not None else "NO",
            "size": f"{item.size:,}" if item.size is not None else "-",
            "sender_email": item.sender_email,
        }
        for item in islice(iter_attachment_references(store), max(0, limit))
    ]

    if not rows:
        click.echo("No attachments found.")
        return

    _output(rows, columns, fmt)
    click.echo(f"\n{len(rows)} attachment(s) shown.")


@cli.command("audit-hfl")
@click.argument(
    "paths", nargs=-1, required=True,
    type=click.Path(dir_okay=False, readable=True, exists=True, path_type=Path),
)
def audit_hfl(paths: tuple[Path, ...]) -> None:
    """Count decoded frames in Outlook HFL files without displaying payloads."""
    from hxdecode.hfl import iter_decoded_hfl_frames, iter_hfl_frames, iter_hfl_records

    totals: Counter[str] = Counter()
    for path in paths:
        data = path.read_bytes()
        totals["files"] += 1
        totals["file_bytes"] += len(data)
        totals["successor_verified_frames"] += sum(1 for _ in iter_hfl_frames(data))
        for frame, payload in iter_decoded_hfl_frames(data):
            totals["decoded_frames"] += 1
            totals["decoded_frame_bytes"] += frame.size
            totals["expanded_payload_bytes"] += len(payload)
            records = sum(1 for _ in iter_hfl_records(payload))
            totals["record_framed_payloads"] += bool(records)
            totals["inner_records"] += records
    for label in (
        "files", "file_bytes", "successor_verified_frames", "decoded_frames",
        "decoded_frame_bytes", "expanded_payload_bytes", "record_framed_payloads", "inner_records",
    ):
        click.echo(f"{label}: {totals[label]}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main() -> None:
    """Entry point for console_scripts."""
    cli()


if __name__ == "__main__":
    main()
