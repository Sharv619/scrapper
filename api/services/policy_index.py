"""Read and validate a local public-policy index."""

import json
from pathlib import Path
from urllib.parse import urlsplit

SCHEMA_VERSION = 1
MAX_INDEX_BYTES = 32 * 1024 * 1024


def validate_index(index: object) -> dict:
    if not isinstance(index, dict):
        raise ValueError("Index must be an object")
    version = index.get("schema_version", 0)
    if type(version) is not int or version not in (0, SCHEMA_VERSION):
        raise ValueError("Unsupported index version")
    documents, chunks = index.get("documents"), index.get("chunks")
    if type(documents) is not int or documents < 0 or not isinstance(chunks, list):
        raise ValueError("Invalid index structure")
    identifiers = set()
    sources = set()
    for chunk in chunks:
        if not isinstance(chunk, dict):
            raise ValueError("Invalid policy passage")
        required = ("title", "text") if version == 0 else (
            "title", "text", "url", "id", "source_id", "source_version",
        )
        if any(not isinstance(chunk.get(key), str) or not chunk[key].strip() for key in required):
            raise ValueError("Invalid policy passage fields")
        for key in ("url", "date", "kind", "publisher"):
            if not isinstance(chunk.get(key, ""), str):
                raise ValueError("Invalid source metadata")
        if chunk.get("url"):
            url = urlsplit(chunk["url"])
            if url.scheme != "https" or not url.hostname or url.username or url.password:
                raise ValueError("Invalid public source URL")
        if version == SCHEMA_VERSION:
            if chunk["id"] in identifiers:
                raise ValueError("Duplicate policy passage ID")
            identifiers.add(chunk["id"])
            sources.add(chunk["source_id"])
    if version == SCHEMA_VERSION and len(sources) != documents:
        raise ValueError("Document count does not match the index")
    return index


def read_index(path: Path) -> tuple[str, dict]:
    empty = {"documents": 0, "chunks": []}
    try:
        with path.open("rb") as file:
            payload = file.read(MAX_INDEX_BYTES + 1)
        if len(payload) > MAX_INDEX_BYTES:
            return "invalid", empty
        index = validate_index(json.loads(payload))
    except FileNotFoundError:
        return "missing", empty
    except (OSError, ValueError, RecursionError):
        return "invalid", empty
    return ("ready" if index["chunks"] else "empty"), index
