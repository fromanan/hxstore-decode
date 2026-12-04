import struct
from types import SimpleNamespace

from hxdecode import attachment


def test_attachment_references_keep_provenance_and_reject_external_paths(tmp_path, monkeypatch):
    directory = tmp_path / "Files/S0/7/Attachments"
    directory.mkdir(parents=True)
    fixture = directory / "one.txt"
    fixture.write_bytes(b"fixture")
    outside = tmp_path / "outside.txt"
    outside.touch()
    (directory / "link.txt").symlink_to(outside)
    prefix = "~/Files/S0/7/Attachments/"
    values = [
        "IPM.Note", "Example attachment", prefix + "one.txt", prefix + "one.txt",
        "Missing attachment", prefix + "missing.txt", prefix + "link.txt",
        prefix + "../../../../../outside.txt",
    ]
    data = "\0".join(values).encode("utf-16le")
    record = SimpleNamespace(
        raw_data=bytes(8) + struct.pack("<I", 0x10013),
        slot_header=SimpleNamespace(file_offset=4096),
    )
    monkeypatch.setattr(attachment, "decode_store_record", lambda *_: (21, data, "declared_length"))
    store = SimpleNamespace(path=tmp_path / "HxStore.hxd", iter_data_records=lambda: iter([record]))
    refs = list(attachment.iter_attachment_references(store))
    assert [ref.disk_path.name for ref in refs] == ["one.txt", "missing.txt"]
    assert [ref.size for ref in refs] == [7, None]
    assert all(ref.record_id == 21 and ref.record_offset == 4096 and ref.in_mail_record for ref in refs)
