from pathlib import Path

import pytest

from hxdecode.attachment_file import open_cached_attachment


REFERENCE = "Files/S0/3/Attachments/17/fixture.txt"


def make_file(profile, data=b"fixture"):
    path = profile / REFERENCE
    path.parent.mkdir(parents=True)
    path.write_bytes(data)
    return path


def test_reads_expected_regular_attachment(tmp_path):
    make_file(tmp_path)
    with open_cached_attachment(tmp_path, REFERENCE, 7) as attachment:
        assert attachment.read() == b"fixture"


@pytest.mark.parametrize("reference", [
    "/Files/S0/3/Attachments/17/fixture.txt",
    "Files/S0/3/Attachments/17/..",
    "Files/S0/3/EFMData/17/fixture.txt",
])
def test_rejects_non_attachment_paths(tmp_path, reference):
    with pytest.raises(ValueError):
        with open_cached_attachment(tmp_path, reference, 7):
            pass


def test_rejects_changed_size_and_symlinked_file(tmp_path):
    path = make_file(tmp_path)
    with pytest.raises(OSError):
        with open_cached_attachment(tmp_path, REFERENCE, 8):
            pass
    path.unlink()
    external = tmp_path / "elsewhere"
    external.write_bytes(b"fixture")
    path.symlink_to(external)
    with pytest.raises(OSError):
        with open_cached_attachment(tmp_path, REFERENCE, 7):
            pass


def test_rejects_symlinked_parent_even_when_target_stays_inside_profile(tmp_path):
    path = make_file(tmp_path)
    actual = path.parent.with_name("18")
    path.parent.rename(actual)
    path.parent.symlink_to(Path(actual.name))
    with pytest.raises(OSError):
        with open_cached_attachment(tmp_path, REFERENCE, 7):
            pass
