"""Open a verified local attachment reference without following filesystem links."""

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path, PurePosixPath
import re
import stat


def _attachment_parts(relative_path: str) -> tuple[str, ...]:
    parts = PurePosixPath(relative_path).parts
    if (
        len(parts) != 6
        or parts[0] != "Files"
        or not re.fullmatch(r"S[0-9]+", parts[1])
        or not re.fullmatch(r"[0-9]+", parts[2])
        or parts[3] != "Attachments"
        or not re.fullmatch(r"[0-9]+", parts[4])
        or parts[5] in ("", ".", "..")
        or "\\" in parts[5]
        or any(ord(char) < 32 for char in parts[5])
    ):
        raise ValueError("Unrecognized Outlook attachment path.")
    return parts


def attachment_file_version(stream) -> tuple[int, int, int]:
    """Identify the opened file and the metadata of its current version."""
    info = os.fstat(stream.fileno())
    return info.st_ino, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def open_cached_attachment(profile: Path, relative_path: str, expected_size: int):
    """Open a regular, unchanged-size attachment by its indexed relative path.

    Each component is opened with no symlink following. The expected size is
    the observed local file size, not the decoded message's attachment size.
    """
    if expected_size < 0:
        raise ValueError("Invalid cached attachment size.")
    parts = _attachment_parts(relative_path)
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as stack:
        parent = os.open(profile, directory_flags)
        stack.callback(os.close, parent)
        for name in parts[:-1]:
            parent = os.open(name, directory_flags, dir_fd=parent)
            stack.callback(os.close, parent)
        descriptor = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        stack.callback(os.close, descriptor)
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size != expected_size:
            raise OSError("Attachment is not a regular file of the observed size.")
        stream = stack.enter_context(os.fdopen(descriptor, "rb", closefd=False))
        yield stream
