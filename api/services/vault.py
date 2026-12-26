"""Manage an upload and its generated previews as one local lifecycle."""
from contextlib import contextmanager
from pathlib import Path
import re

from .storage import atomic_write, sync_directory

UPLOAD_ID = re.compile(r"ghost_[0-9a-f]{10}(?:[0-9a-f]{22})?")


def marker(vault: Path, request_id: str) -> Path:
    return vault / ".operations" / request_id


def artifacts(directory: Path, request_id: str) -> list[Path]:
    return [path for path in directory.glob(f"{request_id}_*") if path.is_file() or path.is_symlink()]


def remove_files(vault: Path, previews: Path, request_id: str) -> None:
    for directory in (previews, vault):
        for path in artifacts(directory, request_id):
            path.unlink(missing_ok=True)
        sync_directory(directory)


@contextmanager
def pending_upload(vault: Path, previews: Path, audit: Path, request_id: str):
    operation = marker(vault, request_id)
    operation.parent.mkdir(mode=0o700, exist_ok=True)
    sync_directory(vault)
    atomic_write(operation, b"upload")
    try:
        yield
    except Exception:
        # The immutable record may have been written before its latest mirror failed.
        # Leave the marker in that case so startup can keep the committed upload.
        if not (audit / f"{request_id}.json").is_file():
            remove_files(vault, previews, request_id)
            operation.unlink(missing_ok=True)
        raise
    else:
        operation.unlink(missing_ok=True)


def recover_uploads(vault: Path, previews: Path, audit: Path) -> None:
    for operation in (vault / ".operations").glob("ghost_*"):
        if not UPLOAD_ID.fullmatch(operation.name):
            continue
        if operation.read_bytes() != b"upload":
            continue
        if not (audit / f"{operation.name}.json").is_file():
            remove_files(vault, previews, operation.name)
        operation.unlink()


def list_uploads(vault: Path, previews: Path, *, limit: int, before: str | None) -> list[dict]:
    ids = set()
    for path in vault.iterdir():
        prefix, separator, basename = path.name.partition("_")
        identifier, separator2, original_name = basename.partition("_")
        if not (separator and separator2 and original_name):
            continue
        key = f"{prefix}_{identifier}"
        if UPLOAD_ID.fullmatch(key) and path.is_file() and not path.is_symlink():
            if (before is None or key < before) and not marker(vault, key).exists():
                ids.add(key)
    return [
        {"request_id": key, "preview_count": len(artifacts(previews, key))}
        for key in sorted(ids, reverse=True)[:limit]
    ]
