from pathlib import Path
from types import SimpleNamespace

from hxdecode import category_delta
from hxdecode.omc_categories import OmcCategory


def test_pair_delta_ignores_duplicate_copies_and_relocated_pairs(monkeypatch):
    category = OmcCategory("1234567890123456", "Fixture", 1)
    ident = int(category.category_id, 16)
    pair = ident.to_bytes(8, "little") + bytes(36) + ident.to_bytes(8, "big")
    before = SimpleNamespace(path=Path("/old/HxStore.hxd"), rows=[(1, pair), (2, pair)])
    after = SimpleNamespace(path=Path("/new/HxStore.hxd"), rows=[(1, b"new" + pair), (1, pair), (3, pair)])
    monkeypatch.setattr(category_delta, "_identified_payloads", lambda store: iter(store.rows))
    monkeypatch.setattr(category_delta, "read_omc_category_catalogs",
                        lambda profile: iter([(None, category)]) if profile == Path("/new") else iter(()))
    assert category_delta.audit_category_pair_delta(before, after) == {
        "catalog_ids_compared": 1, "before_pairs": 2, "after_pairs": 2, "unchanged_pairs": 1,
        "added_pairs": 1, "removed_pairs": 1,
    }
