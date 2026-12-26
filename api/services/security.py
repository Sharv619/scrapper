from __future__ import annotations
import hashlib
import re
from pathlib import Path
from typing import Any
from api.config import INJECTION_PATTERNS, PII_RISK_WEIGHTS, SENSITIVE_PATTERNS

def secure_filename(filename: str) -> str:
    name = Path(filename or "upload.bin").name
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return cleaned or "upload.bin"


def token_for(label: str, value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"<{label.upper().replace(' ', '_')}_{digest}>"


def ghost_text(text: str) -> str:
    ghosted = text
    for label, pattern in sorted(
        SENSITIVE_PATTERNS.items(),
        key=lambda item: PII_RISK_WEIGHTS.get(item[0], 10),
        reverse=True,
    ):
        ghosted = pattern.sub(lambda match: token_for(label, match.group(0)), ghosted)
    return ghosted


def detect_sensitive_types(
    text: str = "", filename: str = "", content_type: str = ""
) -> list[str]:
    detected = {
        label for label, pattern in SENSITIVE_PATTERNS.items() if pattern.search(text)
    }

    lower_name = filename.lower()
    if any(term in lower_name for term in ("passport", "license", "licence", "id")):
        detected.add("Identity Document")
    if any(term in lower_name for term in ("invoice", "bank", "paystub", "tax")):
        detected.add("Financial Document")
    if any(term in lower_name for term in ("resume", "cv", "contract")):
        detected.add("Personal Document")
    if content_type.startswith("image/"):
        detected.add("Image Metadata")
        detected.add("Visual Identifier")

    return sorted(detected) or ["No sensitive pattern detected"]


def score_content(content: str) -> dict[str, Any]:
    matches = [pattern.pattern for pattern in INJECTION_PATTERNS if pattern.search(content)]
    sensitive_types = detect_sensitive_types(content)
    sensitive_hits = [
        item for item in sensitive_types if item != "No sensitive pattern detected"
    ]

    pii_score = sum(PII_RISK_WEIGHTS.get(item, 14) for item in sensitive_hits)
    prompt_score = len(matches) * 38
    risk_score = min(98, prompt_score + pii_score + 8)
    risk_level = classify_risk(risk_score)
    blocked = bool(matches)
    if matches:
        verdict = "Prompt Injection Blocked"
    elif sensitive_hits:
        verdict = "PII Ghosting Required"
    else:
        verdict = "Heuristic Check Completed"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "blocked": blocked,
        "verdict": verdict,
        "detected_sensitive_types": sensitive_types,
        "injection_matches": matches,
        "routing_decision": route_decision(
            blocked=blocked,
            sensitive_hits=sensitive_hits,
            ghosted_preview=ghost_text(content),
            original=content,
        ),
    }


def classify_risk(score: int) -> str:
    if score >= 70:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def route_decision(
    *,
    blocked: bool,
    sensitive_hits: list[str],
    ghosted_preview: str,
    original: str,
) -> dict[str, Any]:
    if blocked:
        return {
            "destination": "blocked",
            "external_send_allowed": False,
            "reason": "Prompt injection or high-risk PII detected.",
        }
    return {
        "destination": "local_processing",
        "external_send_allowed": False,
        "reason": "Scoring is local; external synthesis requires explicit operator opt-in.",
    }


def badges(*, blocked: bool = False, ghosted: bool = False) -> list[dict[str, str]]:
    result = [{"label": "Heuristic Check Completed", "tone": "verified"}]
    if blocked:
        result.append({"label": "Prompt Injection Blocked", "tone": "blocked"})
    result.append({"label": "LOCAL_ONLY", "tone": "local"})
    if ghosted:
        result.append({"label": "Ghosted", "tone": "ghosted"})
    return result


def security_badges(
    *, blocked: bool = False, ghosted: bool = False, risk_level: str = "low"
) -> list[dict[str, str]]:
    result = badges(blocked=blocked, ghosted=ghosted)
    tone = {"high": "blocked", "medium": "ghosted", "low": "verified"}.get(
        risk_level, "verified"
    )
    result.append({"label": f"{risk_level.upper()} RISK", "tone": tone})
    return result


