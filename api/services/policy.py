from __future__ import annotations
import json
import os
import re
from typing import Any
from urllib.error import URLError
from urllib.request import Request
from api.config import ENV_PATH, POLICY_INDEX_PATH, POLICY_SOURCES_DIR
from .routing import external_enabled, ollama_base, record_transfer
from .http import provider_open

def policy_status(check_llm: bool = False) -> dict[str, Any]:
    index = load_policy_index()
    return {
        "root": str(POLICY_SOURCES_DIR),
        "index_path": str(POLICY_INDEX_PATH),
        "policy_index_exists": POLICY_INDEX_PATH.exists(),
        "indexed_documents": index.get("documents", 0),
        "indexed_chunks": len(index.get("chunks", [])),
        "openrouter_ready": external_enabled() and os.getenv("LAUNCHPAD_USE_OPENROUTER", "0") == "1" and bool(openrouter_api_key()),
        "ollama_ready": ollama_ready() if check_llm else False,
        "rag_enabled": POLICY_INDEX_PATH.exists(),
        "mode": "australian_ai_policy_rag",
    }


def ollama_ready(timeout: float = 0.45) -> bool:
    try:
        base_url = ollama_base()
        with provider_open(f"{base_url}/api/tags", timeout=timeout) as response:
            return 200 <= response.status < 500
    except (OSError, URLError, TimeoutError, ValueError):
        return False


def load_dotenv() -> None:
    if not ENV_PATH.exists():
        return
    for raw_line in ENV_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def openrouter_api_key() -> str:
    load_dotenv()
    return (
        os.getenv("OPENROUTER_API_KEY")
        or os.getenv("OPENROUTER_API")
        or os.getenv("openrouter_api")
        or ""
    )


def load_policy_index() -> dict[str, Any]:
    if not POLICY_INDEX_PATH.exists():
        return {"documents": 0, "chunks": []}
    try:
        return json.loads(POLICY_INDEX_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"documents": 0, "chunks": []}


def query_policy_companion(message: str) -> dict[str, Any]:
    index = load_policy_index()
    chunks = index.get("chunks", [])
    if not chunks:
        return {
            "available": False,
            "answer": "",
            "sources": [],
            "error": "Australian AI policy index has not been built yet. Run tools/build_policy_corpus.py.",
        }

    matches = search_policy_chunks(message, chunks, limit=6)
    if not matches:
        return {
            "available": True,
            "answer": "No matching policy passages found.",
            "sources": [],
            "mode": "policy_no_match",
        }

    try:
        answer, provider = synthesize_policy_answer(message, matches)
        return {
            "available": True,
            "answer": answer,
            "sources": normalize_policy_sources(matches if provider == "policy_openrouter_rag" else matches[:5]),
            "mode": provider,
        }
    except Exception:
        answer = extractive_policy_answer(message, matches)
        return {
            "available": True,
            "answer": answer,
            "sources": normalize_policy_sources(matches[:5]),
            "mode": "policy_lexical_rag",
            "error": "Provider synthesis failed; local extractive answer returned",
        }


def search_policy_chunks(query: str, chunks: list[dict[str, Any]], limit: int = 6) -> list[dict[str, Any]]:
    cleaned_query = re.sub(r"^/(search|policy)\s+", "", query.strip(), flags=re.I)
    terms = tokenize(cleaned_query)
    if not terms:
        return []

    phrase = cleaned_query.lower()
    scored = []
    for chunk in chunks:
        haystack = f"{chunk.get('title', '')} {chunk.get('publisher', '')} {chunk.get('kind', '')} {chunk.get('text', '')}".lower()
        title = str(chunk.get("title", "")).lower()
        score = 0.0
        for term in terms:
            score += min(haystack.count(term), 8)
            if term in title:
                score += 5
        if len(phrase) >= 12 and phrase in haystack:
            score += 18
        if score and any(term in {"law", "laws", "legal", "regulation", "regulations", "privacy", "guardrails", "safety"} for term in terms):
            if chunk.get("kind") in {"legal_landscape", "guardrails", "privacy_guidance", "law_guidance", "standard"}:
                score += 5
        if score:
            scored.append((score, chunk))

    scored.sort(key=lambda item: item[0], reverse=True)
    return [chunk for _, chunk in scored[:limit]]


def tokenize(value: str) -> list[str]:
    stopwords = {
        "the", "and", "for", "with", "that", "this", "what", "when", "where", "does",
        "have", "from", "into", "about", "please", "should", "would", "could", "are",
        "how", "all", "you", "your", "our", "use", "using", "ai", "artificial", "intelligence",
    }
    return [
        token
        for token in re.findall(r"[a-z0-9][a-z0-9-]{2,}", value.lower())
        if token not in stopwords
    ]


def normalize_policy_sources(chunks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    sources = []
    seen: set[str] = set()
    for chunk in chunks:
        key = str(chunk.get("url") or chunk.get("title"))
        if key in seen:
            continue
        seen.add(key)
        sources.append(
            {
                "title": chunk.get("title", "Australian AI policy source"),
                "uri": chunk.get("url", ""),
                "excerpt": chunk.get("text", "")[:260],
                "source_type": chunk.get("kind", "policy"),
                "publisher": chunk.get("publisher", ""),
                "date": chunk.get("date", ""),
            }
        )
        if len(sources) >= 3:
            break
    return sources


def synthesize_policy_answer(query: str, chunks: list[dict[str, Any]]) -> tuple[str, str]:
    key = openrouter_api_key() if external_enabled() else ""
    if not key or os.getenv("LAUNCHPAD_USE_OPENROUTER", "0") != "1":
        return extractive_policy_answer(query, chunks), "policy_lexical_rag"

    model = os.getenv("OPENROUTER_MODEL", "openai/gpt-4o-mini")
    prompt = build_policy_prompt(query, chunks)
    payload = {
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are Launchpad's Australian AI policy assistant. Use only the supplied "
                    "Australian policy/regulatory context. Be practical, concise, and clear that "
                    "this is policy guidance for a demo, not legal advice."
                ),
            },
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.2,
        "max_tokens": 900,
    }
    request = Request(
        "https://openrouter.ai/api/v1/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "HTTP-Referer": "http://localhost:8080",
            "X-Title": "Launchpad Phone Demo",
        },
        method="POST",
    )
    timeout = int(os.getenv("OPENROUTER_TIMEOUT", "45"))
    transfer = record_transfer('openrouter', 'openrouter.ai', len(request.data), external=True)
    try:
        with provider_open(request, timeout=timeout) as response:
            result = json.loads(response.read().decode("utf-8"))
        transfer['outcome'] = 'completed'
    except Exception:
        transfer['outcome'] = 'failed'
        raise
    choices = result.get("choices") or []
    content = choices[0].get("message", {}).get("content") if choices else ""
    if not content:
        raise RuntimeError("OpenRouter returned no answer content")
    return content.strip(), "policy_openrouter_rag"


def build_policy_prompt(query: str, chunks: list[dict[str, Any]]) -> str:
    context_blocks = []
    for index, chunk in enumerate(chunks[:6], start=1):
        context_blocks.append(
            "\n".join(
                [
                    f"Source {index}: {chunk.get('title', 'Untitled')}",
                    f"Publisher: {chunk.get('publisher', 'unknown')}",
                    f"URL: {chunk.get('url', '')}",
                    "Text:",
                    chunk.get("text", "")[:1800],
                ]
            )
        )
    return f"""Question:
{query}

Policy context:
{chr(10).join(context_blocks)}

Answer requirements:
- Start with the practical answer.
- Include a short compliance checklist if the user asks what to do.
- Mention relevant Australian policy areas such as privacy, safety, transparency, accountability, human oversight, online safety, and high-risk AI only when supported by the context.
- Cite source titles inline.
- Do not invent laws or say the system guarantees compliance.
"""


def extractive_policy_answer(query: str, chunks: list[dict[str, Any]]) -> str:
    if not chunks:
        return "I could not find policy context for that yet. Build the policy corpus first."
    lines = [
        "I found relevant Australian AI policy context. This is demo guidance, not legal advice.",
        "",
        "Closest obligations and safeguards to check:",
    ]
    for chunk in chunks[:5]:
        excerpt = first_policy_sentence(chunk.get("text", ""))
        lines.append(f"- {excerpt} ({chunk.get('title')})")
    lines.append("")
    lines.append("Use the cited sources in the audit panel as the authority trail before making a compliance decision.")
    return "\n".join(lines)


def first_policy_sentence(text: str) -> str:
    compact = re.sub(r"\s+", " ", text).strip()
    sentences = re.split(r"(?<=[.!?])\s+", compact)
    for sentence in sentences:
        if 70 <= len(sentence) <= 260:
            return sentence
    return compact[:240]


