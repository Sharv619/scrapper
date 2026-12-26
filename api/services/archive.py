"""Search an operator-provided, read-only archive export without provider egress."""
import json
import os
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from .policy import first_policy_sentence, search_policy_chunks

MAX_ARCHIVE_BYTES = 16 * 1024 * 1024


def read_archive() -> tuple[str, list[dict]]:
    configured = os.getenv("LAUNCHPAD_ARCHIVE_INDEX")
    if not configured:
        return "disabled", []
    try:
        with Path(configured).open("rb") as file:
            payload = file.read(MAX_ARCHIVE_BYTES + 1)
        if len(payload) > MAX_ARCHIVE_BYTES:
            return "invalid", []
        index = json.loads(payload)
        if not isinstance(index, dict) or index.get("schema_version") != 1 or not isinstance(index.get("chunks"), list):
            return "invalid", []
        for chunk in index["chunks"]:
            if not isinstance(chunk, dict) or any(
                not isinstance(chunk.get(key), str) or not 0 < len(chunk[key]) <= limit
                for key, limit in (("id", 256), ("text", 12000))
            ):
                return "invalid", []
    except FileNotFoundError:
        return "missing", []
    except (OSError, ValueError, RecursionError):
        return "invalid", []
    return ("ready" if index["chunks"] else "empty"), index["chunks"]


def archive_status() -> dict:
    state, chunks = read_archive()
    return {"state": state, "available": state == "ready", "indexed_chunks": len(chunks), "mode": "archive_lexical"}


def query_archive(question: str) -> dict:
    state, chunks = read_archive()
    if state != "ready":
        return {"available": False, "mode": "archive_unavailable", "sources": [],
                "error": f"Private Archive is {state}. Configure a local archive export to enable it."}
    # Discard archive metadata before search and expose only opaque passage IDs in audit.
    matches = search_policy_chunks(question, [{"id": c["id"], "text": c["text"]} for c in chunks], limit=5)
    sources = [{"source_id": "private-archive", "chunk_id": uuid5(NAMESPACE_URL, "launchpad-archive:" + c["id"]).hex}
               for c in matches]
    if not matches:
        return {"available": True, "answer": "No matching archive passages found.", "sources": [], "mode": "archive_no_match"}
    answer = "\n".join(f"[{i}] {first_policy_sentence(c['text'], question)}" for i, c in enumerate(matches, start=1))
    return {"available": True, "answer": answer, "sources": sources, "mode": "archive_lexical"}
