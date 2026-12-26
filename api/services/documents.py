from __future__ import annotations
import json
import os
import re
import base64
from pathlib import Path
from typing import Any
from urllib.request import Request
from api.config import DOCUMENT_RULES, ENTITY_PATTERNS, GHOSTED_OUTPUTS_DIR, IMAGE_EXTENSIONS
from .security import token_for
from .storage import atomic_write
from .routing import ollama_base, record_transfer
from .http import provider_open
from io import BytesIO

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
            f"{ollama_base()}/api/chat",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        transfer = record_transfer('ollama-vision', 'loopback', len(request.data), external=False)
        with provider_open(request, timeout=int(os.getenv("LAUNCHPAD_VISION_TIMEOUT", "45"))) as response:
            payload = response.read(65537)
        if len(payload) > 65536:
            raise ValueError("Vision response too large")
        result = json.loads(payload)
        content = result["message"]["content"]
        parsed = json.loads(content)
        text = parsed["text"]
        confidence = parsed.get("confidence", 0.72)
        if not isinstance(text, str) or len(text) > 16000 or type(confidence) not in (int, float) or not 0 <= confidence <= 1:
            raise ValueError("Invalid vision response")
        transfer["outcome"] = "completed"
        return {"text": text, "confidence": confidence}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        if "transfer" in locals():
            transfer["outcome"] = "failed"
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
            if original.width * original.height > 16_000_000:
                return None
            image = ImageOps.exif_transpose(original).convert("RGB")
    except Exception:
        if "transfer" in locals():
            transfer["outcome"] = "failed"
        return None

    width, height = image.size
    if width < 32 or height < 32:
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
        buffer = BytesIO()
        preview.convert("RGB").save(buffer, format="PNG", optimize=True)
        atomic_write(output_path, buffer.getvalue())

        return {
            "redacted_image_path": f"/ghosted_outputs/{output_name}",
            "redacted_image_url": f"/ghosted_outputs/{output_name}",
            "redaction_mode": "local_text_region_mask",
            "redaction_summary": (
                "Visible text-like regions were detected locally and covered in the image. "
                "Exact per-field visual redaction still requires an OCR engine with bounding boxes."
            ),
            "redaction_boxes": min(len(boxes), 80),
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
    buffer = BytesIO()
    preview.convert("RGB").save(buffer, format="PNG", optimize=True)
    atomic_write(output_path, buffer.getvalue())

    return {
        "redacted_image_path": f"/ghosted_outputs/{output_name}",
        "redacted_image_url": f"/ghosted_outputs/{output_name}",
        "redaction_mode": "blurred_visual_preview",
        "redaction_summary": (
            "Image output was pixelated and overlaid with mask bands because "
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




def public_document_analysis(analysis):
    # Allowlist structural metadata. All entity values and model prose are private.
    return {key: analysis[key] for key in (
        'document_type', 'type_confidence', 'processing_status', 'vision_confidence'
    ) if key in analysis} | {'extracted_entities': [
        {'field_name': e['field_name'], 'pii': e['pii'], 'confidence': e['confidence']}
        for e in analysis.get('extracted_entities', [])
    ]}
