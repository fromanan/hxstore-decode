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
