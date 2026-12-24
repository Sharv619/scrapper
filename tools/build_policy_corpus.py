from __future__ import annotations

import argparse
import hashlib
import html.parser
import json
import math
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
SOURCES_PATH = ROOT / "policy_sources" / "sources.json"
POLICY_SOURCES_DIR = ROOT / "policy_sources"
POLICY_INDEX_DIR = ROOT / "policy_index"
CHUNKS_PATH = POLICY_INDEX_DIR / "chunks.json"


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
    parser = argparse.ArgumentParser(description="Build the Launchpad Australian AI policy RAG corpus.")
    parser.add_argument("--no-embeddings", action="store_true", help="Skip Ollama embeddings and build lexical-only chunks.")
    parser.add_argument("--embed-model", default="nomic-embed-text")
    parser.add_argument("--ollama-url", default="http://localhost:11434")
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()

    POLICY_SOURCES_DIR.mkdir(parents=True, exist_ok=True)
    POLICY_INDEX_DIR.mkdir(parents=True, exist_ok=True)

    sources = json.loads(SOURCES_PATH.read_text(encoding="utf-8"))
    documents = []
    for source in sources:
        print(f"Loading {source['title']}")
        try:
            text = load_source(source, timeout=args.timeout)
        except Exception as exc:
            print(f"  skipped: {exc}", file=sys.stderr)
            continue
        if len(text) < 300:
            print("  skipped: extracted text too short", file=sys.stderr)
            continue
        documents.append({"source": source, "text": text})

    chunks = []
    for document in documents:
        chunks.extend(chunk_document(document["source"], document["text"]))

    if not args.no_embeddings:
        add_embeddings(chunks, args.ollama_url.rstrip("/"), args.embed_model, args.timeout)

    payload = {
        "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "embedding_model": None if args.no_embeddings else args.embed_model,
        "documents": len(documents),
        "chunks": chunks,
    }
    CHUNKS_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Wrote {len(chunks)} chunks from {len(documents)} documents to {CHUNKS_PATH}")
    return 0


def load_source(source: dict, timeout: int) -> str:
    source_type = source.get("type")
    if source_type == "pdf":
        pdf_path = POLICY_SOURCES_DIR / source["filename"]
        txt_path = pdf_path.with_suffix(".txt")
        if not pdf_path.exists():
            download(source["url"], pdf_path, timeout)
        if not txt_path.exists() or txt_path.stat().st_mtime < pdf_path.stat().st_mtime:
            subprocess.run(["pdftotext", "-layout", str(pdf_path), str(txt_path)], check=True)
        return txt_path.read_text(encoding="utf-8", errors="ignore")

    if source_type == "html":
        html_path = POLICY_SOURCES_DIR / f"{source['slug']}.html"
        text_path = POLICY_SOURCES_DIR / f"{source['slug']}.txt"

        # Note: HTML sources are currently fetched every time to check for updates
        # as there's no local 'original' with a mtime like PDF.
        html_text = fetch(source["url"], timeout)
        html_path.write_text(html_text, encoding="utf-8", errors="ignore")
        extractor = TextExtractor()
        extractor.feed(html_text)
        text = extractor.text()
        text_path.write_text(text, encoding="utf-8")
        return text

    raise ValueError(f"Unknown source type {source_type!r}")


def fetch(url: str, timeout: int) -> str:
    request = Request(url, headers={"User-Agent": "LaunchpadPolicyRAG/0.1"})
    with urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", errors="ignore")


def download(url: str, path: Path, timeout: int) -> None:
    request = Request(url, headers={"User-Agent": "LaunchpadPolicyRAG/0.1"})
    with urlopen(request, timeout=timeout) as response:
        path.write_bytes(response.read())


def chunk_document(source: dict, text: str, chunk_size: int = 1600, overlap: int = 220) -> list[dict]:
    clean = normalize_text(text)
    if not clean:
        return []

    chunks = []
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
                    "title": source["title"],
                    "url": source["url"],
                    "kind": source.get("kind", "policy"),
                    "jurisdiction": source.get("jurisdiction", "Australia"),
                    "publisher": source.get("publisher", ""),
                    "date": source.get("date", ""),
                    "chunk_index": index,
                    "text": body,
                    "embedding": None,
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


def add_embeddings(chunks: list[dict], ollama_url: str, model: str, timeout: int) -> None:
    for index, chunk in enumerate(chunks, start=1):
        try:
            chunk["embedding"] = embed_text(chunk["text"], ollama_url, model, timeout)
        except Exception as exc:
            print(f"  embedding failed for {chunk['id']}: {exc}", file=sys.stderr)
            chunk["embedding"] = None
        if index % 25 == 0:
            print(f"  embedded {index}/{len(chunks)} chunks")


def embed_text(text: str, ollama_url: str, model: str, timeout: int) -> list[float]:
    import urllib.request

    payload = json.dumps({"model": model, "input": [text]}).encode("utf-8")
    request = urllib.request.Request(
        f"{ollama_url}/api/embed",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            result = json.loads(response.read().decode("utf-8"))
    except (OSError, URLError) as exc:
        raise RuntimeError(f"Ollama embed request failed: {exc}") from exc

    embeddings = result.get("embeddings")
    if embeddings:
        return embeddings[0]
    embedding = result.get("embedding")
    if embedding:
        return embedding
    raise RuntimeError("Ollama did not return an embedding")


if __name__ == "__main__":
    raise SystemExit(main())
