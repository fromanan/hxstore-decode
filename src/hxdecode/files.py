"""Resolve file references within the Outlook profile's Files directory."""

from pathlib import Path, PurePosixPath


def resolve_profile_file(profile: Path, reference: str, kind: str) -> Path | None:
    """Return a contained path for an Outlook file reference.

    The referenced file can be missing. Absolute paths, parent traversal, and
    symlinks that leave the profile's Files directory are rejected.
    """
    if not reference.startswith("~/Files/"):
        return None
    relative = PurePosixPath(reference[2:])
    if ".." in relative.parts or kind not in relative.parts[1:-1]:
        return None
    try:
        root = profile.resolve() / "Files"
        path = (profile / relative).resolve()
    except (OSError, RuntimeError):
        return None
    return path if path.is_relative_to(root) else None
