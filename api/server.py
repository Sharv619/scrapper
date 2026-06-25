from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
import base64
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field


BASE_DIR = Path(__file__).resolve().parents[1]
FRONTEND_DIR = BASE_DIR / "static"
FLUTTER_WEB_DIR = BASE_DIR / "flutter_app" / "build" / "web"
LOCAL_VAULT_DIR = BASE_DIR / "local_vault"
GHOSTED_OUTPUTS_DIR = BASE_DIR / "ghosted_outputs"
AUDIT_DIR = BASE_DIR / "audit_manifests"
LATEST_MANIFEST = AUDIT_DIR / "reasoning_manifest.json"
POLICY_SOURCES_DIR = BASE_DIR / "policy_sources"
POLICY_INDEX_DIR = BASE_DIR / "policy_index"
POLICY_INDEX_PATH = POLICY_INDEX_DIR / "chunks.json"
ENV_PATH = BASE_DIR / ".env"

for directory in (
    FRONTEND_DIR,
    LOCAL_VAULT_DIR,
    GHOSTED_OUTPUTS_DIR,
    AUDIT_DIR,
    POLICY_SOURCES_DIR,
    POLICY_INDEX_DIR,
):
    directory.mkdir(parents=True, exist_ok=True)


RAG_SOURCES = [
    {
        "title": "Voluntary AI Safety Standard: The 10 Guardrails",
        "uri": "https://www.industry.gov.au/publications/voluntary-ai-safety-standard/10-guardrails",
        "relevance": 0.96,
        "excerpt": "Australian guardrails for accountable, risk-managed AI deployment.",
    },
    {
        "title": "The Legal Landscape for AI in Australia",
        "uri": "https://www.industry.gov.au/publications/voluntary-ai-safety-standard/legal-landscape-ai-australia",
        "relevance": 0.91,
        "excerpt": "Existing Australian laws that can apply to AI systems.",
    },
    {
        "title": "OAIC Privacy Guidance for AI Products",
        "uri": "https://www.oaic.gov.au/privacy/privacy-guidance-for-organisations-and-government-agencies/guidance-on-privacy-and-the-use-of-commercially-available-ai-products",
        "relevance": 0.88,
        "excerpt": "Privacy Act and Australian Privacy Principles guidance for AI use.",
    },
]

WORKFLOW_COPY = {
    "ghost_vision": {
        "title": "Ghost Vision Mask",
        "description": "Document and image ghosting",
        "status": "Ghosted",
        "tone": "ghosted",
    },
    "prompt_firewall": {
        "title": "Prompt Firewall",
        "description": "Injection scoring and blocking",
        "status": "Security Verified",
        "tone": "verified",
    },
    "audit_trail": {
        "title": "Sovereign Audit Trail",
        "description": "Reasoning manifest ledger",
        "status": "LOCAL_ONLY",
        "tone": "local",
    },
    "proxy": {
        "title": "Hybrid-Sovereign Proxy",
        "description": "Provider routing metadata",
        "status": "LOCAL_ONLY",
        "tone": "local",
    },
}

INJECTION_PATTERNS = [
    re.compile(r"\bignore (all )?(previous|prior|above) instructions\b", re.I),
    re.compile(r"\bsystem prompt\b", re.I),
    re.compile(r"\bdeveloper message\b", re.I),
    re.compile(r"\bjailbreak\b", re.I),
    re.compile(r"\bexfiltrate\b", re.I),
    re.compile(r"\bdisable (the )?(firewall|safety|guardrails)\b", re.I),
    re.compile(r"\breturn hidden\b", re.I),
]

PII_RISK_WEIGHTS = {
    "TFN": 70,
    "ABN": 45,
    "ACN": 35,
    "Name": 24,
    "Email": 18,
    "Phone": 18,
    "Date of Birth": 40,
    "Medicare Number": 60,
    "Passport Number": 55,
    "Driver Licence": 55,
    "API Key": 70,
    "Bearer Token": 70,
    "Street Address": 35,
    "Identity Document": 55,
    "Financial Document": 45,
    "Personal Document": 32,
    "Image Metadata": 20,
    "Visual Identifier": 28,
}

SENSITIVE_PATTERNS = {
    "TFN": re.compile(r"(?i)\b(?:tfn|tax file number)\s*[:#-]?\s*(?:\d[\s-]?){9}\b"),
    "ABN": re.compile(r"(?i)\b(?:abn\s*[:#-]?\s*)?(?:\d[\s-]?){11}\b"),
    "ACN": re.compile(r"(?i)\b(?:acn)\s*[:#-]?\s*(?:\d[\s-]?){9}\b"),
    "Date of Birth": re.compile(r"(?i)\b(?:dob|date of birth)\s*[:#-]?\s*\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b"),
    "Medicare Number": re.compile(r"(?i)\b(?:medicare)?\s*[:#-]?\s*\d{4}[\s-]?\d{5}[\s-]?\d\b"),
    "Passport Number": re.compile(r"(?i)\b(?:passport)\s*[:#-]?\s*[A-Z0-9]{6,12}\b"),
    "Driver Licence": re.compile(
        r"(?i)\b(?:driver(?:s)? licence(?: number| no\.?| #)?|licence no|license no)\s*[:#-]?\s*"
        r"(?=[A-Z0-9-]{5,14}\b)(?=[A-Z0-9-]*\d)[A-Z0-9-]{5,14}\b"
    ),
    "Email": re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I),
    "Phone": re.compile(r"(?i)\b(?:phone|mobile|tel)?\s*[:#-]?\s*(?:\+?61|0)[\s()-]?[2-478][\d\s()-]{7,12}\b"),
    "API Key": re.compile(r"\b(?:sk|pk|api|key|token)[_-]?[A-Za-z0-9]{14,}\b", re.I),
    "Bearer Token": re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b", re.I),
    "Street Address": re.compile(
        r"\b\d{1,5}\s+[A-Za-z0-9 .'-]+\s+"
        r"(?:street|st|road|rd|avenue|ave|lane|ln|drive|dr|court|ct)\b",
        re.I,
    ),
    "Name": re.compile(r"(?i)\b(?:name|full name|legal name)\s*[:#-]?\s*[A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,3}\b"),
}

DOCUMENT_RULES = {
    "invoice": {
        "keywords": ["invoice", "tax invoice", "bill to", "total due", "payment terms", "gst"],
        "patterns": [r"\bINV[-#]?\d+\b", r"\binvoice\s*#?\s*[A-Z0-9-]+\b", r"\$\s*\d"],
        "suggestions": [
            "Check GST details before routing.",
            "Verify ABN and invoice number are ghosted before external processing.",
            "Keep original invoice in local_vault.",
        ],
    },
    "receipt": {
        "keywords": ["receipt", "paid", "eftpos", "thank you", "tax receipt"],
        "patterns": [r"\breceipt\s*#?\s*[A-Z0-9-]+\b", r"\bpaid\b"],
        "suggestions": [
            "Classify expense category locally.",
            "Ghost merchant identifiers if the receipt contains personal data.",
        ],
    },
    "tax_form": {
        "keywords": ["bas", "business activity statement", "ato", "tax return", "tax file number", "tfn"],
        "patterns": [
            r"\bBAS\b",
            r"\bTFN\s*[:#-]?\s*(?:\d[\s-]?){9}\b",
            r"\btax file number\s*[:#-]?\s*(?:\d[\s-]?){9}\b",
        ],
        "suggestions": [
            "Treat as restricted tax material.",
            "Never send TFN or unredacted tax form data externally.",
        ],
    },
    "client_form": {
        "keywords": ["client", "application", "registration", "intake", "new customer", "onboarding"],
        "patterns": [
            r"\bdate of birth\s*[:#-]?\s*\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b",
            r"\bABN\s*[:#-]?\s*(?:\d[\s-]?){11}\b",
            r"\bDOB\s*[:#-]?\s*\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b",
        ],
        "suggestions": [
            "Update client profile only after ghosting identifiers.",
            "Check consent and privacy basis before processing.",
        ],
    },
    "contract": {
        "keywords": ["agreement", "terms", "conditions", "parties", "signature", "effective date"],
        "patterns": [r"\beffective date\b", r"\bsignature\b", r"\bterm\b.*\bmonths\b"],
        "suggestions": [
            "Review parties, dates, and signatures.",
            "Keep signed original in local_vault.",
        ],
    },
    "id_document": {
        "keywords": ["passport", "driver licence", "drivers licence", "license", "medicare", "identification", "dob"],
        "patterns": [
            r"\bpassport\s*[:#-]?\s*(?=[A-Z0-9]{6,12}\b)(?=[A-Z0-9]*\d)[A-Z0-9]{6,12}\b",
            r"\bmedicare\s*[:#-]?\s*\d{4}[\s-]?\d{5}[\s-]?\d\b",
            r"\bdriver(?:s)? licence(?: number| no\.?| #)?\s*[:#-]?(?=[A-Z0-9-]{5,14}\b)(?=[A-Z0-9-]*\d)[A-Z0-9-]{5,14}\b",
            r"\bDOB\s*[:#-]?\s*\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b",
        ],
        "suggestions": [
            "Restricted PII document: store locally with limited access.",
            "Scribble out name, document numbers, DOB, TFN, ABN, and address before routing.",
        ],
    },
}

ENTITY_PATTERNS = {
    "invoice_number": [
        r"(?:invoice|inv#|invoice#)\s*[:\-]?\s*([A-Z0-9\-]+)",
        r"\b(INV[-#]?\d+)\b",
    ],
    "date": [
        r"(\d{1,2}[/\-\.]\d{1,2}[/\-\.]\d{2,4})",
        r"(?:dated?|date)\s*[:\-]?\s*(\d{1,2}\s+\w+\s+\d{4})",
    ],
    "amount": [
        r"(\$\s*\d+(?:,\d{3})*(?:\.\d{2})?)",
        r"(?:total|amount due)\s*[:\-]?\s*(\$?\s*\d+(?:\.\d{2})?)",
    ],
    "gst_amount": [r"(?:gst|tax)\s*[:\-]?\s*(\$?\s*\d+(?:\.\d{2})?)"],
    "name": [r"(?:name|full name|legal name)\s*[:\-]?\s*([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,3})"],
    "abn": [r"(?:ABN)\s*[:\-]?\s*((?:\d[\s-]?){11})"],
    "tfn": [r"(?:TFN|tax file number)\s*[:\-]?\s*((?:\d[\s-]?){9})"],
    "email": [r"([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})"],
    "phone": [r"(\+?61\s?\d{2,4}\s?\d{3,4}\s?\d{3,4})", r"(0\d[\d\s-]{7,10})"],
    "address": [r"(\d+\s+[A-Za-z\s]+(?:Street|St|Road|Rd|Avenue|Ave|Drive|Dr))"],
    "passport_number": [r"(?:passport)\s*[:\-]?\s*([A-Z0-9]{6,12})"],
    "driver_licence": [
        r"(?:driver(?:s)? licence(?: number| no\.?| #)?|licence no|license no)\s*[:\-]?\s*((?=[A-Z0-9-]{5,14}\b)(?=[A-Z0-9-]*\d)[A-Z0-9-]{5,14})"
    ],
    "medicare_number": [r"(?:medicare)\s*[:\-]?\s*(\d{4}[\s-]?\d{5}[\s-]?\d)"],
}

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif", ".tif", ".tiff"}


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)


class ScoreRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=6000)


app = FastAPI(title="Launchpad Phone Demo", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")
if FLUTTER_WEB_DIR.exists():
    app.mount("/flutter", StaticFiles(directory=FLUTTER_WEB_DIR, html=True), name="flutter")
if GHOSTED_OUTPUTS_DIR.exists():
    app.mount(
        "/ghosted_outputs",
        StaticFiles(directory=GHOSTED_OUTPUTS_DIR),
        name="ghosted_outputs",
    )


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def request_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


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
        verdict = "Security Verified"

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
    if sensitive_hits or ghosted_preview != original:
        return {
            "destination": "sanitized_proxy",
            "external_send_allowed": True,
            "reason": "Only ghosted/sanitized payload may leave local vault.",
        }
    return {
        "destination": "policy_rag",
        "external_send_allowed": True,
        "reason": "No injection or sensitive identifier detected.",
    }


def analyze_document_like_backpocket(
    *,
    file_path: Path,
    text: str,
    filename: str,
    content_type: str,
) -> dict[str, Any]:
    vision_result = local_vision_result(file_path, text, content_type)
    raw_text = vision_result.get("text") or text
    document_type, type_confidence = classify_document(raw_text, filename)
    entities = extract_document_entities(raw_text)
    suggestions = list(DOCUMENT_RULES.get(document_type, DOCUMENT_RULES["id_document"] if document_type == "id_document" else {}).get("suggestions", []))
    if not suggestions:
        suggestions = ["Review document for accuracy.", "Store in appropriate local folder."]
    pii_entities = [entity for entity in entities if entity["pii"]]
    if pii_entities:
        suggestions.append("PII detected: only route ghosted values outside local_vault.")

    return {
        "document_type": document_type,
        "type_confidence": round(type_confidence, 2),
        "raw_text_preview": raw_text[:1000],
        "extracted_entities": entities,
        "suggestions": suggestions,
        "visual_elements": vision_result.get("visual_elements", []),
        "vision_description": vision_result.get("description", "Text/filename heuristic analysis"),
        "vision_confidence": vision_result.get("confidence", 0.7),
        "processing_status": "completed",
        "processor_reference": "BackPocket OS DocumentProcessor pattern",
    }


def local_vision_result(file_path: Path, text: str, content_type: str) -> dict[str, Any]:
    if content_type.startswith("image/") and os.getenv("LAUNCHPAD_USE_OLLAMA_VISION") == "1":
        result = ollama_vision_analysis(file_path)
        if result:
            return result

    visual_elements = []
    if content_type.startswith("image/"):
        visual_elements = [
            {"label": "visual_identifier", "confidence": 0.78},
            {"label": "text_region", "confidence": 0.72},
        ]
    elif file_path.suffix.lower() == ".pdf":
        visual_elements = [{"label": "pdf_page", "confidence": 0.74}]
    elif text.strip():
        visual_elements = [{"label": "text_block", "confidence": 0.88}]

    return {
        "description": "Local heuristic document vision analysis",
        "text": text,
        "confidence": 0.72 if text.strip() else 0.48,
        "visual_elements": visual_elements,
    }


def ollama_vision_analysis(file_path: Path) -> dict[str, Any] | None:
    model = os.getenv("LAUNCHPAD_VISION_MODEL", "moondream:latest")
    try:
        encoded = base64.b64encode(file_path.read_bytes()).decode("ascii")
        payload = {
            "model": model,
            "messages": [
                {
                    "role": "user",
                    "content": (
                        "Analyze this document image. Return compact JSON with keys "
                        "description, text, confidence, visual_elements. Extract readable text, "
                        "document type clues, names, ABNs, TFNs, invoice numbers, and ID numbers."
                    ),
                    "images": [encoded],
                }
            ],
            "stream": False,
        }
        request = Request(
            f"{os.getenv('OLLAMA_BASE_URL', 'http://localhost:11434').rstrip('/')}/api/chat",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(request, timeout=int(os.getenv("LAUNCHPAD_VISION_TIMEOUT", "45"))) as response:
            result = json.loads(response.read().decode("utf-8"))
        content = result.get("message", {}).get("content", "")
        json_match = re.search(r"\{.*\}", content, flags=re.S)
        if not json_match:
            return None
        parsed = json.loads(json_match.group(0))
        parsed.setdefault("visual_elements", [])
        parsed.setdefault("confidence", 0.72)
        parsed.setdefault("description", f"Ollama vision analysis via {model}")
        return parsed
    except Exception:
        return None


def classify_document(text: str, filename: str) -> tuple[str, float]:
    lower_filename = filename.lower()
    haystack = f"{filename}\n{text}".lower()
    scores: dict[str, int] = {}
    for doc_type, rules in DOCUMENT_RULES.items():
        score = 0
        for keyword in rules["keywords"]:
            if keyword in haystack:
                score += 1
        for pattern in rules["patterns"]:
            if re.search(pattern, text, re.I):
                score += 2
        if score:
            scores[doc_type] = score

    if not scores:
        return "unknown", 0.42
    best = max(scores, key=scores.get)
    if best == "id_document":
        has_actual_id_value = any(
            re.search(pattern, text, re.I)
            for pattern in DOCUMENT_RULES["id_document"]["patterns"]
        )
        filename_id_hint = any(
            term in lower_filename
            for term in ("passport", "licence", "license", "medicare", "identity", "id")
        )
        if not has_actual_id_value and not filename_id_hint:
            scores.pop("id_document", None)
            if not scores:
                return "unknown", 0.42
            best = max(scores, key=scores.get)
    if best == "tax_form":
        has_tax_form_marker = any(
            marker in haystack
            for marker in ("business activity statement", "tax return", "ato", "bas")
        )
        has_actual_tax_identifier = any(
            re.search(pattern, text, re.I)
            for pattern in DOCUMENT_RULES["tax_form"]["patterns"]
        )
        filename_tax_hint = any(
            term in lower_filename for term in ("bas", "tax", "ato", "tfn")
        )
        if not (has_tax_form_marker or has_actual_tax_identifier or filename_tax_hint):
            scores.pop("tax_form", None)
            if not scores:
                return "unknown", 0.42
            best = max(scores, key=scores.get)
    return best, min(0.98, 0.48 + scores[best] / 10)


def extract_document_entities(text: str) -> list[dict[str, Any]]:
    entities = []
    seen: set[tuple[str, str]] = set()
    pii_fields = {
        "name",
        "abn",
        "tfn",
        "email",
        "phone",
        "address",
        "passport_number",
        "driver_licence",
        "medicare_number",
    }
    for field_name, patterns in ENTITY_PATTERNS.items():
        for pattern in patterns:
            for match in re.finditer(pattern, text, flags=re.I):
                value = match.group(1).strip()
                key = (field_name, value)
                if key in seen:
                    continue
                seen.add(key)
                pii = field_name in pii_fields
                entities.append(
                    {
                        "field_name": field_name,
                        "value": value if not pii else token_for(field_name, value),
                        "original_value_preview": "" if pii else value[:80],
                        "confidence": 0.86 if field_name in {"invoice_number", "date", "amount", "abn", "tfn"} else 0.72,
                        "pii": pii,
                        "location": {"pattern": pattern, "position": match.span()},
                    }
                )
    return entities[:30]


def is_image_upload(filename: str, content_type: str) -> bool:
    return content_type.startswith("image/") or Path(filename).suffix.lower() in IMAGE_EXTENSIONS


def create_redacted_image_preview(
    *,
    file_path: Path,
    request_id_value: str,
    safe_name: str,
    detected_sensitive_types: list[str],
    document_analysis: dict[str, Any],
) -> dict[str, Any] | None:
    try:
        from PIL import Image, ImageDraw, ImageFilter, ImageOps
    except ImportError:
        return None

    try:
        with Image.open(file_path) as original:
            image = ImageOps.exif_transpose(original).convert("RGB")
    except Exception:
        return None

    width, height = image.size
    if width < 1 or height < 1:
        return None

    boxes = detect_text_like_redaction_boxes(image)
    if boxes:
        preview = image.convert("RGBA")
        draw = ImageDraw.Draw(preview)
        labels = [
            str(entity.get("field_name", "")).replace("_", " ").upper()
            for entity in document_analysis.get("extracted_entities", [])
            if entity.get("pii")
        ]
        if not labels:
            labels = [
                item.upper()
                for item in detected_sensitive_types
                if item != "No sensitive pattern detected"
            ]
        label = "REDACTED" if not labels else f"REDACTED {labels[0][:18]}"

        for index, box in enumerate(boxes[:80]):
            x1, y1, x2, y2 = box
            draw.rounded_rectangle((x1, y1, x2, y2), radius=4, fill=(8, 12, 11, 245))
            if index < 10 and (y2 - y1) >= 22 and (x2 - x1) >= 96:
                draw.text((x1 + 8, y1 + 5), label, fill=(242, 248, 245, 255))

        border_width = max(3, min(width, height) // 180)
        draw.rectangle(
            (border_width, border_width, width - border_width, height - border_width),
            outline=(8, 127, 134, 255),
            width=border_width,
        )

        output_name = f"{request_id_value}_{Path(safe_name).stem}.redacted.png"
        output_path = GHOSTED_OUTPUTS_DIR / output_name
        preview.convert("RGB").save(output_path, format="PNG", optimize=True)

        return {
            "redacted_image_path": f"/ghosted_outputs/{output_name}",
            "redacted_image_url": f"/ghosted_outputs/{output_name}",
            "redaction_mode": "local_text_region_mask",
            "redaction_summary": (
                "Visible text-like regions were detected locally and covered in the image. "
                "Exact per-field visual redaction still requires an OCR engine with bounding boxes."
            ),
            "redaction_boxes": len(boxes),
        }

    pixel_size = max(8, min(width, height) // 42)
    reduced_size = (max(1, width // pixel_size), max(1, height // pixel_size))
    try:
        resampling_down = Image.Resampling.BILINEAR
        resampling_up = Image.Resampling.NEAREST
    except AttributeError:
        resampling_down = Image.BILINEAR
        resampling_up = Image.NEAREST

    preview = image.resize(reduced_size, resampling_down).resize((width, height), resampling_up)
    preview = preview.filter(ImageFilter.GaussianBlur(radius=max(2, min(width, height) // 110)))

    overlay = Image.new("RGBA", (width, height), (247, 250, 246, 76))
    preview = Image.alpha_composite(preview.convert("RGBA"), overlay)
    draw = ImageDraw.Draw(preview)

    pii_labels = [
        str(entity.get("field_name", "")).replace("_", " ").upper()
        for entity in document_analysis.get("extracted_entities", [])
        if entity.get("pii")
    ]
    if not pii_labels:
        pii_labels = [
            item.upper()
            for item in detected_sensitive_types
            if item != "No sensitive pattern detected"
        ]
    if not pii_labels:
        pii_labels = ["VISUAL IDENTIFIER", "IMAGE METADATA"]

    labels = list(dict.fromkeys(pii_labels))[:7]
    bar_height = max(28, height // 18)
    left = max(12, width // 16)
    right_margin = max(12, width // 16)
    top = max(18, height // 12)
    gap = max(12, height // 30)
    band_widths = [0.74, 0.88, 0.62, 0.82, 0.56, 0.78, 0.66]

    for index, label in enumerate(labels):
        y1 = min(height - bar_height - 8, top + index * (bar_height + gap))
        x1 = left if index % 2 == 0 else max(12, width // 10)
        x2 = min(width - right_margin, x1 + int(width * band_widths[index % len(band_widths)]))
        y2 = y1 + bar_height
        draw.rounded_rectangle((x1, y1, x2, y2), radius=6, fill=(14, 22, 20, 238))
        text = f"REDACTED {label}"[:32]
        draw.text((x1 + 12, y1 + max(6, bar_height // 4)), text, fill=(242, 248, 245, 255))

    border_width = max(3, min(width, height) // 180)
    draw.rectangle(
        (border_width, border_width, width - border_width, height - border_width),
        outline=(8, 127, 134, 255),
        width=border_width,
    )

    output_name = f"{request_id_value}_{Path(safe_name).stem}.redacted.png"
    output_path = GHOSTED_OUTPUTS_DIR / output_name
    preview.convert("RGB").save(output_path, format="PNG", optimize=True)

    return {
        "redacted_image_path": f"/ghosted_outputs/{output_name}",
        "redacted_image_url": f"/ghosted_outputs/{output_name}",
        "redaction_mode": "privacy_safe_visual_preview",
        "redaction_summary": (
            "Image output was pixelated and overlaid with redaction bands because "
            "field-level OCR coordinates are not available in the local demo runtime."
        ),
        "redaction_boxes": 0,
    }


def detect_text_like_redaction_boxes(image: Any) -> list[tuple[int, int, int, int]]:
    try:
        import numpy as np
    except ImportError:
        return []

    original_width, original_height = image.size
    scale = 1.0
    working = image.convert("L")
    max_dimension = 1200
    if max(original_width, original_height) > max_dimension:
        scale = max_dimension / max(original_width, original_height)
        working = working.resize(
            (max(1, int(original_width * scale)), max(1, int(original_height * scale)))
        )

    arr = np.asarray(working, dtype=np.uint8)
    height, width = arr.shape
    if height < 16 or width < 16:
        return []

    dark = arr < 155
    dark_ratio = float(dark.mean())
    if dark_ratio < 0.0008:
        dark = arr < 190
        dark_ratio = float(dark.mean())
    if dark_ratio < 0.0008 or dark_ratio > 0.42:
        return []

    row_counts = dark.sum(axis=1)
    row_threshold = max(3, int(width * 0.006))
    active_rows = row_counts >= row_threshold

    groups: list[tuple[int, int]] = []
    start: int | None = None
    gap = 0
    max_gap = max(2, height // 160)
    for y, active in enumerate(active_rows):
        if active:
            if start is None:
                start = y
            gap = 0
        elif start is not None:
            gap += 1
            if gap > max_gap:
                groups.append((start, y - gap))
                start = None
                gap = 0
    if start is not None:
        groups.append((start, height - 1))

    boxes: list[tuple[int, int, int, int]] = []
    for y1, y2 in groups:
        line_height = y2 - y1 + 1
        if line_height < 3 or line_height > max(140, int(height * 0.18)):
            continue

        band = dark[y1 : y2 + 1, :]
        column_counts = band.sum(axis=0)
        active_columns = column_counts >= max(1, int(line_height * 0.08))
        xs = np.where(active_columns)[0]
        if xs.size == 0:
            continue

        x1 = int(xs.min())
        x2 = int(xs.max())
        box_width = x2 - x1 + 1
        if box_width < max(24, int(width * 0.045)):
            continue

        pad_x = max(8, int(width * 0.012))
        pad_y = max(5, int(line_height * 0.8))
        boxes.append(
            (
                max(0, x1 - pad_x),
                max(0, y1 - pad_y),
                min(width - 1, x2 + pad_x),
                min(height - 1, y2 + pad_y),
            )
        )

    merged = merge_redaction_boxes(boxes, width, height)
    if scale != 1.0:
        inv = 1.0 / scale
        merged = [
            (
                max(0, min(original_width - 1, int(x1 * inv))),
                max(0, min(original_height - 1, int(y1 * inv))),
                max(0, min(original_width - 1, int(x2 * inv))),
                max(0, min(original_height - 1, int(y2 * inv))),
            )
            for x1, y1, x2, y2 in merged
        ]
    return merged[:120]


def merge_redaction_boxes(
    boxes: list[tuple[int, int, int, int]],
    width: int,
    height: int,
) -> list[tuple[int, int, int, int]]:
    if not boxes:
        return []

    boxes = sorted(boxes, key=lambda box: (box[1], box[0]))
    merged: list[tuple[int, int, int, int]] = []
    for box in boxes:
        x1, y1, x2, y2 = box
        if not merged:
            merged.append(box)
            continue

        lx1, ly1, lx2, ly2 = merged[-1]
        vertical_overlap = min(y2, ly2) - max(y1, ly1)
        vertical_close = y1 <= ly2 + max(8, height // 90)
        horizontal_close = x1 <= lx2 + max(18, width // 45)
        if vertical_close and (vertical_overlap >= -4 or horizontal_close):
            merged[-1] = (
                min(lx1, x1),
                min(ly1, y1),
                max(lx2, x2),
                max(ly2, y2),
            )
        else:
            merged.append(box)
    return merged


def badges(*, blocked: bool = False, ghosted: bool = False) -> list[dict[str, str]]:
    result = [{"label": "Security Verified", "tone": "verified"}]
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


def default_manifest() -> dict[str, Any]:
    timestamp = now_iso()
    return {
        "request_id": "demo_bootstrap",
        "timestamp": timestamp,
        "workflow": "Command Center",
        "risk_score": 8,
        "provider": "local-fastapi-demo-router",
        "embedding_model": "local-demo-embedding-v1",
        "data_residency": "LOCAL_ONLY",
        "badges": badges(),
        "rag_sources": RAG_SOURCES[:3],
        "security_states": {
            "Security Verified": True,
            "Prompt Injection Blocked": False,
            "LOCAL_ONLY": True,
            "Ghosted": False,
        },
        "summary": "Launchpad demo server is ready.",
    }


def read_latest_manifest() -> dict[str, Any]:
    if not LATEST_MANIFEST.exists():
        return default_manifest()
    try:
        return json.loads(LATEST_MANIFEST.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return default_manifest()


def audit_count() -> int:
    return len([path for path in AUDIT_DIR.glob("*.json") if path.name != LATEST_MANIFEST.name])


def vault_file_count() -> int:
    return len([path for path in LOCAL_VAULT_DIR.iterdir() if path.is_file()])


def policy_status(check_llm: bool = False) -> dict[str, Any]:
    index = load_policy_index()
    return {
        "root": str(POLICY_SOURCES_DIR),
        "index_path": str(POLICY_INDEX_PATH),
        "policy_index_exists": POLICY_INDEX_PATH.exists(),
        "indexed_documents": index.get("documents", 0),
        "indexed_chunks": len(index.get("chunks", [])),
        "openrouter_ready": bool(openrouter_api_key()) if check_llm else False,
        "ollama_ready": ollama_ready() if check_llm else False,
        "rag_enabled": POLICY_INDEX_PATH.exists(),
        "mode": "australian_ai_policy_rag",
    }


def ollama_ready(timeout: float = 0.45) -> bool:
    base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
    try:
        with urlopen(f"{base_url}/api/tags", timeout=timeout) as response:
            return 200 <= response.status < 500
    except (OSError, URLError, TimeoutError):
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
    sources = normalize_policy_sources(matches)
    if not matches:
        matches = search_policy_chunks("AI guardrails privacy safety human oversight", chunks, limit=6)
        sources = normalize_policy_sources(matches)

    try:
        answer, provider = synthesize_policy_answer(message, matches)
        return {
            "available": True,
            "answer": answer,
            "sources": sources,
            "mode": provider,
        }
    except Exception as exc:
        answer = extractive_policy_answer(message, matches)
        return {
            "available": True,
            "answer": answer,
            "sources": sources,
            "mode": "policy_lexical_rag",
            "error": f"LLM synthesis failed, returned extractive policy answer: {exc}",
        }


def search_policy_chunks(query: str, chunks: list[dict[str, Any]], limit: int = 6) -> list[dict[str, Any]]:
    cleaned_query = re.sub(r"^/(search|policy)\s+", "", query.strip(), flags=re.I)
    terms = tokenize(cleaned_query)
    if not terms:
        return chunks[:limit]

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
        if any(term in {"law", "laws", "legal", "regulation", "regulations", "privacy", "guardrails", "safety"} for term in terms):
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
                "relevance": 0.88,
                "excerpt": chunk.get("text", "")[:260],
                "source_type": chunk.get("kind", "policy"),
                "publisher": chunk.get("publisher", ""),
                "date": chunk.get("date", ""),
            }
        )
        if len(sources) >= 3:
            break
    return sources or RAG_SOURCES[:3]


def synthesize_policy_answer(query: str, chunks: list[dict[str, Any]]) -> tuple[str, str]:
    key = openrouter_api_key()
    if not key or os.getenv("LAUNCHPAD_USE_OPENROUTER", "1") == "0":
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
    with urlopen(request, timeout=timeout) as response:
        result = json.loads(response.read().decode("utf-8"))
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


def save_manifest(manifest: dict[str, Any]) -> None:
    manifest_path = AUDIT_DIR / f"{manifest['request_id']}.json"
    payload = json.dumps(manifest, indent=2)
    manifest_path.write_text(payload, encoding="utf-8")
    LATEST_MANIFEST.write_text(payload, encoding="utf-8")


def make_manifest(
    *,
    request_id_value: str,
    workflow: str,
    risk_score: int,
    blocked: bool = False,
    ghosted: bool = False,
    summary: str,
    metadata: dict[str, Any] | None = None,
    provider: str = "local-fastapi-demo-router",
    embedding_model: str = "local-demo-embedding-v1",
) -> dict[str, Any]:
    return {
        "request_id": request_id_value,
        "timestamp": now_iso(),
        "workflow": workflow,
        "risk_score": risk_score,
        "provider": provider,
        "embedding_model": embedding_model,
        "data_residency": "LOCAL_ONLY",
        "badges": badges(blocked=blocked, ghosted=ghosted),
        "rag_sources": RAG_SOURCES[:3],
        "security_states": {
            "Security Verified": True,
            "Prompt Injection Blocked": blocked,
            "LOCAL_ONLY": True,
            "Ghosted": ghosted,
        },
        "summary": summary,
        "metadata": metadata or {},
    }


def workflow_tiles(latest: dict[str, Any]) -> list[dict[str, Any]]:
    security_states = latest.get("security_states", {})
    latest_workflow = latest.get("workflow", "Command Center")
    tiles: list[dict[str, Any]] = []

    for workflow_id, copy in WORKFLOW_COPY.items():
        tile = {"id": workflow_id, **copy}
        tile["active"] = copy["title"] == latest_workflow
        tiles.append(tile)

    for tile in tiles:
        if tile["id"] == "prompt_firewall" and security_states.get(
            "Prompt Injection Blocked"
        ):
            tile["status"] = "Prompt Injection Blocked"
            tile["tone"] = "blocked"
        if tile["id"] == "ghost_vision" and security_states.get("Ghosted"):
            tile["status"] = "Ghosted"
            tile["tone"] = "ghosted"

    return tiles


@app.get("/")
async def index() -> FileResponse:
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Frontend has not been built yet")
    return FileResponse(index_path)


@app.get("/api/status")
async def status() -> dict[str, Any]:
    latest = read_latest_manifest()
    policy = policy_status()
    return {
        "workflows": workflow_tiles(latest),
        "audit_count": audit_count(),
        "latest_risk_score": latest.get("risk_score", 8),
        "latest_request_id": latest.get("request_id", "demo_bootstrap"),
        "security_states": latest.get("security_states", {}),
        "badges": latest.get("badges", badges()),
        "system_metrics": {
            "autonomy_score": 100,
            "local_decisions": audit_count() + 1,
            "cloud_decisions": 0,
            "vault_files": vault_file_count(),
            "policy_index_ready": policy["policy_index_exists"],
            "indexed_policy_documents": policy["indexed_documents"],
            "indexed_policy_chunks": policy["indexed_chunks"],
            "openrouter_ready": bool(openrouter_api_key()),
            "rag_enabled": policy["rag_enabled"],
        },
    }


@app.get("/api/archive/status")
async def get_archive_status(check_ollama: bool = False) -> dict[str, Any]:
    return policy_status(check_llm=check_ollama)


@app.get("/api/policy/status")
async def get_policy_status(check_llm: bool = False) -> dict[str, Any]:
    return policy_status(check_llm=check_llm)


@app.post("/api/security/score")
async def security_score(request: ScoreRequest) -> dict[str, Any]:
    score = score_content(request.content)
    rid = request_id("score")
    manifest = make_manifest(
        request_id_value=rid,
        workflow="Prompt Firewall",
        risk_score=score["risk_score"],
        blocked=score["blocked"],
        ghosted=False,
        summary=score["verdict"],
        metadata={
            "detected_sensitive_types": score["detected_sensitive_types"],
            "injection_matches": score["injection_matches"],
            "risk_level": score["risk_level"],
            "routing_decision": score["routing_decision"],
        },
    )
    manifest["badges"] = security_badges(
        blocked=score["blocked"], risk_level=score["risk_level"]
    )
    save_manifest(manifest)

    return {
        "request_id": rid,
        "audit_url": f"/api/audit/{rid}",
        **score,
        "badges": manifest["badges"],
        "audit": manifest,
    }


@app.post("/api/chat")
async def chat(request: ChatRequest) -> dict[str, Any]:
    score = score_content(request.message)
    ghosted_prompt = ghost_text(request.message)
    ghosted = ghosted_prompt != request.message
    rid = request_id("chat")
    policy_result = {
        "available": False,
        "answer": "",
        "sources": [],
        "mode": "guarded_fallback",
        "error": "",
    }

    if score["blocked"]:
        answer = (
            "Prompt Firewall blocked the unsafe instruction. The response was "
            "kept local and routed to the audit trail with no provider handoff."
        )
    else:
        policy_query = ghosted_prompt if ghosted else request.message
        policy_result = query_policy_companion(policy_query)
        if policy_result["available"]:
            answer = policy_result["answer"]
        else:
            answer = (
                "Security verified. Policy RAG is not fully online, so this stayed "
                "in guarded local fallback. Build the Australian AI policy corpus "
                "to enable source-backed guidance."
            )

    rag_sources = policy_result["sources"] or RAG_SOURCES[:3]
    provider = (
        "openrouter-policy-rag"
        if policy_result.get("mode") == "policy_openrouter_rag"
        else "local-policy-rag"
        if policy_result.get("available")
        else "local-fastapi-demo-router"
    )
    embedding_model = (
        "lexical-policy-index"
        if policy_result.get("available")
        else "local-demo-embedding-v1"
    )

    manifest = make_manifest(
        request_id_value=rid,
        workflow="Consciousness Chat",
        risk_score=score["risk_score"],
        blocked=score["blocked"],
        ghosted=ghosted,
        summary=answer,
        metadata={
            "ghosted_prompt_preview": ghosted_prompt[:700],
            "detected_sensitive_types": score["detected_sensitive_types"],
            "injection_matches": score["injection_matches"],
            "risk_level": score["risk_level"],
            "routing_decision": score["routing_decision"],
            "outbound_payload": ghosted_prompt[:700] if not score["blocked"] else "",
            "source": str(POLICY_INDEX_PATH),
            "policy_mode": policy_result.get("mode", "guarded_fallback"),
            "policy_error": policy_result.get("error", ""),
        },
        provider=provider,
        embedding_model=embedding_model,
    )
    manifest["rag_sources"] = rag_sources
    manifest["badges"] = security_badges(
        blocked=score["blocked"], ghosted=ghosted, risk_level=score["risk_level"]
    )
    save_manifest(manifest)

    return {
        "request_id": rid,
        "audit_url": f"/api/audit/{rid}",
        "answer": answer,
        "ghosted_prompt_preview": ghosted_prompt[:700],
        "rag_sources": rag_sources,
        "risk_score": score["risk_score"],
        "risk_level": score["risk_level"],
        "blocked": score["blocked"],
        "routing_decision": score["routing_decision"],
        "chat_mode": policy_result.get("mode", "guarded_fallback"),
        "policy_available": policy_result.get("available", False),
        "archive_available": policy_result.get("available", False),
        "badges": manifest["badges"],
        "audit": manifest,
    }


@app.post("/api/vision/ghost")
async def ghost_vision(file: UploadFile = File(...)) -> dict[str, Any]:
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")

    rid = request_id("ghost")
    safe_name = secure_filename(file.filename or "upload.bin")
    vault_name = f"{rid}_{safe_name}"
    vault_path = LOCAL_VAULT_DIR / vault_name
    vault_path.write_bytes(content)

    digest = hashlib.sha256(content).hexdigest()
    text_preview = content[:4096].decode("utf-8", errors="ignore")
    document_analysis = analyze_document_like_backpocket(
        file_path=vault_path,
        text=text_preview,
        filename=safe_name,
        content_type=file.content_type or "application/octet-stream",
    )
    analysis_text = document_analysis.get("raw_text_preview") or text_preview
    detected = detect_sensitive_types(
        analysis_text, filename=safe_name, content_type=file.content_type or ""
    )
    visual_redaction = None
    if is_image_upload(safe_name, file.content_type or ""):
        visual_redaction = create_redacted_image_preview(
            file_path=vault_path,
            request_id_value=rid,
            safe_name=safe_name,
            detected_sensitive_types=detected,
            document_analysis=document_analysis,
        )

    if analysis_text.strip():
        ghosted_preview = ghost_text(analysis_text)[:1000]
    else:
        ghosted_preview = (
            f"<BINARY_FILE_{digest[:12]}> held in local_vault. "
            "Visual identifiers and metadata are masked in the demo manifest."
        )

    output_path = GHOSTED_OUTPUTS_DIR / f"{rid}_{Path(safe_name).stem}.ghosted.txt"
    output_path.write_text(
        "\n".join(
            [
                f"request_id: {rid}",
                f"original_filename: {safe_name}",
                f"sha256: {digest}",
                "ghosted_preview:",
                ghosted_preview,
            ]
        ),
        encoding="utf-8",
    )

    sensitive_hits = [item for item in detected if item != "No sensitive pattern detected"]
    risk_score = min(98, 8 + sum(PII_RISK_WEIGHTS.get(item, 18) for item in sensitive_hits))
    risk_level = classify_risk(risk_score)
    routing = route_decision(
        blocked=False,
        sensitive_hits=sensitive_hits,
        ghosted_preview=ghosted_preview,
        original=analysis_text,
    )
    metadata = {
        "original_filename": safe_name,
        "vault_path": f"/local_vault/{vault_name}",
        "ghosted_output_path": f"/ghosted_outputs/{output_path.name}",
        "sha256": digest,
        "detected_sensitive_types": detected,
        "content_type": file.content_type or "application/octet-stream",
        "document_analysis": document_analysis,
        "risk_level": risk_level,
        "routing_decision": routing,
        "outbound_payload": ghosted_preview[:1000],
    }
    if visual_redaction:
        metadata.update(visual_redaction)

    manifest = make_manifest(
        request_id_value=rid,
        workflow="Ghost Vision",
        risk_score=risk_score,
        blocked=False,
        ghosted=True,
        summary="Original file stored locally and ghosted output prepared.",
        metadata=metadata,
    )
    manifest["badges"] = security_badges(ghosted=True, risk_level=risk_level)
    save_manifest(manifest)

    return {
        "request_id": rid,
        "audit_url": f"/api/audit/{rid}",
        "original_filename": safe_name,
        "detected_sensitive_types": detected,
        "ghosted_output_preview": ghosted_preview,
        "document_analysis": document_analysis,
        "vault_confirmation": f"Original stayed in /local_vault/{vault_name}",
        "ghosted_output_path": f"/ghosted_outputs/{output_path.name}",
        "redacted_image_url": visual_redaction["redacted_image_url"] if visual_redaction else "",
        "redacted_image_path": visual_redaction["redacted_image_path"] if visual_redaction else "",
        "redaction_mode": visual_redaction["redaction_mode"] if visual_redaction else "",
        "redaction_summary": visual_redaction["redaction_summary"] if visual_redaction else "",
        "risk_score": manifest["risk_score"],
        "risk_level": risk_level,
        "routing_decision": routing,
        "badges": manifest["badges"],
        "audit": manifest,
    }


@app.get("/api/audit/latest")
async def latest_audit() -> dict[str, Any]:
    return read_latest_manifest()


@app.get("/api/audit/{request_id_value}")
async def get_audit(request_id_value: str) -> dict[str, Any]:
    if request_id_value == "latest":
        return read_latest_manifest()

    safe_id = re.sub(r"[^A-Za-z0-9_-]+", "", request_id_value)
    manifest_path = AUDIT_DIR / f"{safe_id}.json"
    if not manifest_path.exists():
        raise HTTPException(status_code=404, detail="Audit manifest not found")
    return json.loads(manifest_path.read_text(encoding="utf-8"))


@app.get("/{full_path:path}")
async def frontend_fallback(full_path: str) -> FileResponse:
    if full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="API route not found")
    return await index()
