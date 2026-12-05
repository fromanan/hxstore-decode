import base64
import json

from hxdecode.mail_scan import MailUrlScanMetadata, iter_mail_url_scan_metadata


def test_mail_scan_metadata_reads_repeated_typed_object_once():
    fields = {
        "IsUrlBeingScanned": "", "UrlWriteTime": "Fixture time",
        "ASDirectionality": "1", "PhishEdu": "0", "MsgScanSuspicionLevel": "2",
    }
    token = base64.b64encode(json.dumps(fields, separators=(",", ":")).encode()).decode()
    raw = token.encode("utf-16-le")
    payload = bytes(8) + raw + bytes(2) + raw
    assert list(iter_mail_url_scan_metadata(payload)) == [
        MailUrlScanMetadata(8, "", "Fixture time", "1", "0", "2")
    ]
    fields["MsgScanSuspicionLevel"] = 2
    malformed = base64.b64encode(json.dumps(fields, separators=(",", ":")).encode()).decode()
    assert list(iter_mail_url_scan_metadata(malformed.encode("utf-16-le"))) == []


def test_url_write_time_has_no_inferred_timezone():
    from datetime import datetime
    from hxdecode.mail_scan import parse_url_write_time

    assert parse_url_write_time("12/4/2026 12:01:02 AM") == datetime(2026, 12, 4, 0, 1, 2)
    assert parse_url_write_time("12/4/2026 12:01:02 PM") == datetime(2026, 12, 4, 12, 1, 2)
    assert parse_url_write_time("12/4/2026 13:01:02 PM") is None
    assert parse_url_write_time("2/30/2026 1:01:02 AM") is None
    assert parse_url_write_time("12/4/2026 12:01:02 PM EST") is None
