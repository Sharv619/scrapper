from __future__ import annotations

import argparse
import hashlib
import html.parser
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
from urllib.request import Request


ROOT = Path(__file__).resolve().parents[1]
# Keep both `python -m tools.build_policy_corpus` and the original script entry point.
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT))

from api.config import POLICY_INDEX_PATH
from api.services.http import provider_open
from api.services.policy_index import MAX_INDEX_BYTES, SCHEMA_VERSION, validate_index
from api.services.storage import atomic_write

SOURCES_PATH = ROOT / "policy_sources" / "sources.json"
POLICY_SOURCES_DIR = ROOT / "policy_sources"
CHUNKS_PATH = POLICY_INDEX_PATH
MAX_SOURCE_BYTES = 16 * 1024 * 1024


class TextExtractor(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self.skip_depth = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag in {"script", "style", "svg", "noscript"}:
            self.skip_depth += 1
        if tag in {"p", "div", "section", "article", "li", "tr", "h1", "h2", "h3", "h4", "br"}:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style", "svg", "noscript"} and self.skip_depth:
            self.skip_depth -= 1
        if tag in {"p", "li", "tr", "h1", "h2", "h3", "h4"}:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self.skip_depth:
            return
        text = data.strip()
        if text:
            self.parts.append(text)
            self.parts.append(" ")

    def text(self) -> str:
        text = "".join(self.parts)
        text = re.sub(r"[ \t]+", " ", text)
        text = re.sub(r"\n{3,}", "\n\n", text)
        return text.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the Australian AI policy index from bundled text.")
    parser.add_argument("--refresh", action="store_true", help="Fetch public originals explicitly before building.")
    parser.add_argument("--no-embeddings", action="store_true", help="Compatibility flag; the index uses lexical search.")
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("timeout must be positive")
    try:
        documents, chunks = build_index(refresh=args.refresh, timeout=args.timeout)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"Policy index build failed; the previous index was preserved: {exc}\n")
    print(f"Wrote {chunks} chunks from {documents} documents to {CHUNKS_PATH}")
    return 0


def snapshot_path(source: dict) -> Path:
    if source["type"] == "pdf":
        name = Path(source["filename"]).with_suffix(".txt").name
    else:
        name = f"{Path(source['slug']).name}.txt"
    return POLICY_SOURCES_DIR / name


def build_index(*, refresh: bool = False, timeout: int = 30) -> tuple[int, int]:
    sources = json.loads(SOURCES_PATH.read_text(encoding="utf-8"))
    chunks = []
    documents = 0
    for source in sources:
        snapshot = snapshot_path(source)
        if not refresh and not snapshot.is_file():
            print(f"Skipping source without a bundled snapshot: {source['slug']}", file=sys.stderr)
            continue
        text = refresh_source(source, timeout) if refresh else snapshot.read_text(encoding="utf-8")
        passages = chunk_document(source, text)
        if not passages:
            raise ValueError(f"No usable text for {source['slug']}")
        chunks.extend(passages)
        documents += 1
    if not chunks:
        raise ValueError("No policy snapshots available")
    index = validate_index({
        "schema_version": SCHEMA_VERSION,
        "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mode": "refreshed" if refresh else "bundled",
        "documents": documents,
        "chunks": chunks,
    })
    payload = json.dumps(index, indent=2).encode("utf-8")
    if len(payload) > MAX_INDEX_BYTES:
        raise ValueError("Policy index exceeds the size limit")
    atomic_write(CHUNKS_PATH, payload)
    return documents, len(chunks)


def refresh_source(source: dict, timeout: int) -> str:
    url = urlsplit(source["url"])
    if url.scheme != "https" or not url.hostname or url.username or url.password:
        raise ValueError("Policy sources must use HTTPS")
    request = Request(source["url"], headers={"User-Agent": "LaunchpadPolicyRAG/1.0"})
    with provider_open(request, timeout=timeout) as response:
        payload = response.read(MAX_SOURCE_BYTES + 1)
    if len(payload) > MAX_SOURCE_BYTES:
        raise ValueError(f"Source exceeds the size limit: {source['slug']}")
    if source["type"] == "html":
        extractor = TextExtractor()
        extractor.feed(payload.decode("utf-8", errors="replace"))
        extractor.close()
        return extractor.text()
    if source["type"] == "pdf":
        with TemporaryDirectory() as folder:
            pdf = Path(folder) / "source.pdf"
            pdf.write_bytes(payload)
            result = subprocess.run(["pdftotext", "-layout", str(pdf), "-"],
                                    capture_output=True, check=True, timeout=timeout)
        return result.stdout.decode("utf-8", errors="replace")
    raise ValueError(f"Unsupported source type: {source['type']}")


def chunk_document(source: dict, text: str, chunk_size: int = 1600, overlap: int = 220) -> list[dict]:
    clean = normalize_text(text)
    if not clean:
        return []

    chunks = []
    source_version = hashlib.sha256(clean.encode("utf-8")).hexdigest()
    start = 0
    index = 0
    while start < len(clean):
        end = min(start + chunk_size, len(clean))
        if end < len(clean):
            sentence_end = max(clean.rfind(". ", start, end), clean.rfind("\n", start, end))
            if sentence_end > start + chunk_size // 2:
                end = sentence_end + 1
        body = clean[start:end].strip()
        if len(body) >= 240:
            chunk_id = stable_id(source["slug"], index, body)
            chunks.append(
                {
                    "id": chunk_id,
                    "source_id": source["slug"],
                    "source_version": source_version,
                    "title": source["title"],
                    "url": source["url"],
                    "kind": source.get("kind", "policy"),
                    "jurisdiction": source.get("jurisdiction", "Australia"),
                    "publisher": source.get("publisher", ""),
                    "date": source.get("date", ""),
                    "chunk_index": index,
                    "text": body,
                }
            )
            index += 1
        if end >= len(clean):
            break
        start = max(end - overlap, start + 1)
    return chunks


def normalize_text(text: str) -> str:
    text = text.replace("\x0c", "\n")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n[ \t]+", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def stable_id(slug: str, index: int, text: str) -> str:
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:10]
    return f"{slug}:{index}:{digest}"


if __name__ == "__main__":
    raise SystemExit(main())
