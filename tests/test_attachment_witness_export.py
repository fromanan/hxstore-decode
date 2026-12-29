from types import SimpleNamespace

from hxdecode import attachment_witness_export as export


def test_header_attachment_witness_requires_matching_message_and_unique_blob(monkeypatch):
    identifier = bytes(range(72))
    path = "Files/example"
    message_id = "<fixture@example.test>"
    request = {
        "id": 1, "header_only": True, "attachment_id": identifier.hex(),
        "relative_path": path, "message_id": message_id,
    }
    good = SimpleNamespace(offset=512, status="decoded", payload=message_id.encode("utf-16-le") + b"\0\0" + identifier)
    unrelated = SimpleNamespace(offset=1024, status="decoded", payload="<other@example.test>".encode("utf-16-le"))
    records = [good, unrelated]
    monkeypatch.setattr(export, "iter_blob_decodes", lambda _: iter(records))
    monkeypatch.setattr(export, "corroborate_rich_body_attachment_id",
                        lambda payload, name, identity: "repeated_descriptor" if (name, identity) == (path, identifier) else None)
    store = SimpleNamespace(iter_data_records=lambda: iter(()))
    assert list(export.iter_attachment_witnesses(store, [request])) == [
        {"id": 1, "source_offset": 512, "layout": "repeated_descriptor"},
    ]
    records.append(SimpleNamespace(offset=1536, status="decoded", payload=good.payload))
    assert list(export.iter_attachment_witnesses(store, [request])) == []
    assert list(export.iter_attachment_witnesses(store, [{**request, "report_ambiguity": True}])) == [
        {"id": 1, "layout": "ambiguous"},
    ]
