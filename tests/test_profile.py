from pathlib import Path

import pytest

from hxdecode.constants import HXSTORE_MAGIC
from hxdecode.profile import default_hxstore_path, find_hxstore


def write_profile(name):
    path = default_hxstore_path(name)
    path.parent.mkdir(parents=True)
    path.write_bytes(HXSTORE_MAGIC)
    return path


def test_finds_sole_nondefault_profile(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    expected = write_profile("Main Identity")
    assert find_hxstore() == expected


def test_requires_explicit_path_for_ambiguous_profiles(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    preferred = write_profile("Personal")
    write_profile("Work")
    with pytest.raises(ValueError, match="Multiple HxStore profiles"):
        find_hxstore()
    assert find_hxstore(preferred) == preferred
