from __future__ import annotations
from contextlib import asynccontextmanager
from io import BytesIO
import json
import os
import re
from pathlib import Path
from threading import Lock
from typing import Any, Literal
from fastapi.concurrency import run_in_threadpool
from PIL import Image
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StrictBool
from api.config import (AUDIT_DIR, FLUTTER_WEB_DIR, FRONTEND_DIR, GHOSTED_OUTPUTS_DIR, LOCAL_VAULT_DIR, PII_RISK_WEIGHTS, WORKFLOW_COPY)
from api.services.security import (classify_risk, detect_sensitive_types, ghost_text, route_decision, score_content, secure_filename, security_badges)
from api.services.documents import (classify_document, extract_document_entities, analyze_document_like_backpocket, create_redacted_image_preview, is_image_upload, public_document_analysis)
from api.services.policy import policy_status, query_policy_companion
from api.services.audit import (audit_count, audit_history, make_manifest, public_manifest, read_latest_manifest, request_id, routing_counts, save_manifest, vault_file_count)
from api.services.storage import atomic_write, sync_directory
from api.services.archive import archive_status, query_archive
from api.services.vault import UPLOAD_ID, artifacts, list_uploads, marker, pending_upload, recover_uploads, remove_files
from api.access import AccessBoundary
from api.services.routing import begin_routing, routing_snapshot

# Keep expensive workflows off the API event loop and bound concurrent resource use.
_workflow_lock = Lock()

for directory in (LOCAL_VAULT_DIR, GHOSTED_OUTPUTS_DIR, AUDIT_DIR):
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)

class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)
    mode: Literal["policy", "archive"] = "policy"
    allow_external: StrictBool = False


class ScoreRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=6000)


@asynccontextmanager
async def lifespan(app: FastAPI):
    recover_uploads(LOCAL_VAULT_DIR, GHOSTED_OUTPUTS_DIR, AUDIT_DIR)
    recover_deletions()
    yield


app = FastAPI(title="Launchpad", version="0.2.0", lifespan=lifespan)
app.add_middleware(AccessBoundary)

@app.exception_handler(RequestValidationError)
async def invalid_request(_request, _error):
    # Validation errors can contain the rejected input, including a private prompt.
    return JSONResponse({"detail": "Invalid request parameters"}, status_code=422)


if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")
if FLUTTER_WEB_DIR.exists():
    app.mount("/flutter", StaticFiles(directory=FLUTTER_WEB_DIR, html=True), name="flutter")
@app.get('/ghosted_outputs/{filename}')
async def generated_file(filename: str):
    path = (GHOSTED_OUTPUTS_DIR / filename).resolve()
    if path.parent != GHOSTED_OUTPUTS_DIR.resolve() or not path.is_file() or (GHOSTED_OUTPUTS_DIR / filename).is_symlink():
        raise HTTPException(404, 'Generated file not found')
    return FileResponse(path)


def workflow_tiles(latest: dict[str, Any]) -> list[dict[str, Any]]:
    states = latest.get("security_states", {})
    workflow = latest.get("workflow")
    residency = latest.get("data_residency")
    tiles = {key: {"id": key, **copy, "active": False} for key, copy in WORKFLOW_COPY.items()}
    if latest.get("request_id"):
        tiles["audit_trail"].update(status="Event recorded", active=True)
        tiles["proxy"].update(status=residency or "UNKNOWN", active=True)
        if residency == "EXTERNAL_TRANSFER":
            tiles["proxy"]["tone"] = "ghosted"
    if workflow in {"Prompt Firewall", "Consciousness Chat"}:
        blocked = states.get("Prompt Injection Blocked")
        tiles["prompt_firewall"].update(
            status="Prompt Injection Blocked" if blocked else "Checked",
            tone="blocked" if blocked else "verified",
            active=True,
        )
    if workflow == "Ghost Vision":
        preview_status = latest.get("metadata", {}).get("preview_status")
        tiles["ghost_vision"].update(
            status={"masked": "Mask applied", "preview": "Preview available", "stored": "Stored"}.get(
                preview_status, "Upload recorded"
            ),
            active=True,
        )
    return list(tiles.values())


@app.get("/")
async def index() -> FileResponse:
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Frontend has not been built yet")
    return FileResponse(index_path)


@app.get("/api/status")
async def status() -> dict[str, Any]:
    return await run_in_threadpool(status_snapshot)


def status_snapshot() -> dict[str, Any]:
    latest = read_latest_manifest()
    policy = policy_status()
    counts = routing_counts()
    return {
        "workflows": workflow_tiles(latest),
        "audit_count": audit_count(),
        "latest_risk_score": latest.get("risk_score"),
        "latest_request_id": latest.get("request_id"),
        "security_states": latest.get("security_states", {}),
        "badges": latest.get("badges", []),
        "system_metrics": {
            "autonomy_score": None,
            "local_decisions": counts["local"],
            "cloud_decisions": counts["external"],
            "unknown_decisions": counts["unknown"],
            "vault_files": vault_file_count(),
            "policy_index_ready": policy["rag_enabled"],
            "policy_index_state": policy["policy_index_state"],
            "indexed_policy_documents": policy["indexed_documents"],
            "indexed_policy_chunks": policy["indexed_chunks"],
            "openrouter_ready": policy["openrouter_ready"],
            "rag_enabled": policy["rag_enabled"],
            "archive_state": archive_status()["state"],
        },
    }


@app.get("/api/archive/status")
async def get_archive_status(check_ollama: bool = False) -> dict[str, Any]:
    return await run_in_threadpool(archive_status)


@app.get("/api/policy/status")
async def get_policy_status(check_llm: bool = False) -> dict[str, Any]:
    return await run_in_threadpool(policy_status, check_llm)


@app.post("/api/security/score")
async def security_score(request: ScoreRequest) -> dict[str, Any]:
    begin_routing()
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
    return await run_in_threadpool(run_workflow, process_chat, request)


def run_workflow(operation, *args):
    if not _workflow_lock.acquire(blocking=False):
        raise HTTPException(503, "Another workflow is in progress. Try again shortly.")
    try:
        return operation(*args)
    finally:
        _workflow_lock.release()


def process_chat(request: ChatRequest) -> dict[str, Any]:
    begin_routing()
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
        if request.mode == "archive":
            policy_result = query_archive(policy_query)
        else:
            intent = (rid, score["risk_score"]) if request.allow_external else None
            policy_result = query_policy_companion(policy_query, external_intent=intent)
        if policy_result["available"]:
            answer = policy_result["answer"]
        else:
            answer = policy_result.get("error") or "Policy retrieval is unavailable."

    rag_sources = policy_result["sources"]
    provider = (
        "openrouter-policy-rag"
        if policy_result.get("mode") == "policy_openrouter_rag"
        else "local-policy-rag"
        if policy_result.get("mode") == "policy_lexical_rag"
        else "local-archive"
        if policy_result.get("mode") == "archive_lexical"
        else "local-heuristics"
    )
    embedding_model = (
        "lexical-policy-index"
        if rag_sources and request.mode == "policy"
        else "none"
    )

    manifest = make_manifest(
        request_id_value=rid,
        workflow="Consciousness Chat",
        risk_score=score["risk_score"],
        blocked=score["blocked"],
        ghosted=ghosted,
        summary="Chat processed",
        metadata={
            "detected_sensitive_types": score["detected_sensitive_types"],
            "injection_matches": score["injection_matches"],
            "risk_level": score["risk_level"],
            "routing_decision": score["routing_decision"],
            "policy_mode": policy_result.get("mode", "guarded_fallback"),
        },
        provider=provider,
        embedding_model=embedding_model,
    )
    manifest["routing"] = routing_snapshot(provider)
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
        "routing_decision": {**routing_snapshot(provider), "destination": "blocked" if score["blocked"] else provider},
        "chat_mode": policy_result.get("mode", "guarded_fallback"),
        "policy_available": request.mode == "policy" and policy_result.get("available", False),
        "archive_available": request.mode == "archive" and policy_result.get("available", False),
        "badges": manifest["badges"],
        "audit": manifest,
    }


@app.post("/api/vision/ghost")
async def ghost_vision(file: UploadFile = File(...)) -> dict[str, Any]:
    limit = int(os.getenv('LAUNCHPAD_MAX_UPLOAD_BYTES', '10485760'))
    content = await file.read(limit + 1)
    if len(content) > limit:
        raise HTTPException(413, 'Uploaded file too large')
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")

    return await run_in_threadpool(run_workflow, store_upload, content, file.filename, file.content_type)


def store_upload(content: bytes, filename: str | None, content_type: str | None) -> dict[str, Any]:
    begin_routing()
    extension = Path(secure_filename(filename or "upload.bin")).suffix.lower()
    image_upload = is_image_upload("upload" + extension, content_type or "")
    text_preview = ""
    if image_upload:
        try:
            with Image.open(BytesIO(content), formats=["PNG", "JPEG"]) as image:
                if image.width * image.height > 16_000_000:
                    raise HTTPException(413, "Image exceeds the pixel limit")
                content_type = "image/png" if image.format == "PNG" else "image/jpeg"
                extension = ".png" if image.format == "PNG" else ".jpg"
                image.verify()
        except Image.DecompressionBombError as exc:
            raise HTTPException(413, "Image exceeds the pixel limit") from exc
        except (OSError, SyntaxError, ValueError) as exc:
            raise HTTPException(415, "Upload a valid PNG or JPEG image") from exc
    else:
        if extension != ".txt" and content_type != "text/plain":
            raise HTTPException(415, "Upload a UTF-8 text file, PNG, or JPEG")
        try:
            text = content.decode("utf-8-sig")
            if "\x00" in text:
                raise ValueError("Binary content")
        except ValueError as exc:
            raise HTTPException(415, "Text files must contain UTF-8 text") from exc
        text_preview = text[:4096]
        extension = ".txt"
        content_type = "text/plain"

    rid = request_id("ghost")
    safe_name = "upload" + extension
    vault_name = f"{rid}_{safe_name}"
    vault_path = LOCAL_VAULT_DIR / vault_name
    with pending_upload(LOCAL_VAULT_DIR, GHOSTED_OUTPUTS_DIR, AUDIT_DIR, rid):
        atomic_write(vault_path, content)
        return analyze_upload(rid, safe_name, vault_path, content_type, text_preview, image_upload)


def analyze_upload(rid, safe_name, vault_path, content_type, text_preview, image_upload):
    document_analysis = analyze_document_like_backpocket(
        file_path=vault_path,
        text=text_preview,
        filename=safe_name,
        content_type=content_type,
    )
    analysis_text = document_analysis.get("raw_text_preview") or text_preview
    detected = detect_sensitive_types(
        analysis_text, filename=safe_name, content_type=content_type
    )
    visual_redaction = None
    if image_upload:
        visual_redaction = create_redacted_image_preview(
            file_path=vault_path,
            request_id_value=rid,
            safe_name=safe_name,
            detected_sensitive_types=detected,
            document_analysis=document_analysis,
        )

    masked_text = ghost_text(analysis_text)
    masking_applied = masked_text != analysis_text or bool(
        visual_redaction and visual_redaction["redaction_boxes"]
    )
    ghosted_preview = masked_text[:1000]
    output_url = ""
    if ghosted_preview.strip():
        output_path = GHOSTED_OUTPUTS_DIR / f"{rid}_{Path(safe_name).stem}.ghosted.txt"
        atomic_write(output_path, ghosted_preview.encode("utf-8"))
        output_url = f"/ghosted_outputs/{output_path.name}"

    preview_status = "stored"
    if visual_redaction or output_url:
        preview_status = "masked" if masking_applied else "preview"

    detected_tokens = re.findall(r"<[A-Z_]+_[a-f0-9]+>", ghosted_preview)
    if detected_tokens:
        preview_summary = "Document text retained locally. Detected tokens: " + " ".join(detected_tokens)
    elif visual_redaction or output_url:
        preview_summary = "A private preview is available. Review it before sharing."
    else:
        preview_summary = "Original stored locally. No preview was generated."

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
        "detected_sensitive_types": detected,
        "preview_status": preview_status,
        "risk_level": risk_level,
    }
    if visual_redaction:
        metadata["redaction_boxes"] = visual_redaction["redaction_boxes"]

    manifest = make_manifest(
        request_id_value=rid,
        workflow="Ghost Vision",
        risk_score=risk_score,
        blocked=False,
        ghosted=masking_applied,
        summary="Original file stored locally.",
        metadata=metadata,
    )
    manifest["badges"] = security_badges(ghosted=masking_applied, risk_level=risk_level)
    save_manifest(manifest)

    return {
        "request_id": rid,
        "audit_url": f"/api/audit/{rid}",
        "original_filename": safe_name,
        "preview_status": preview_status,
        "detected_sensitive_types": detected,
        "ghosted_output_preview": preview_summary,
        "document_analysis": public_document_analysis(document_analysis),
        "vault_confirmation": f"Original stayed in /local_vault/{vault_path.name}",
        "ghosted_output_path": output_url,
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


def complete_deletion(upload_id: str) -> dict:
    operation = marker(LOCAL_VAULT_DIR, upload_id)
    event_id = operation.read_text()
    remove_files(LOCAL_VAULT_DIR, GHOSTED_OUTPUTS_DIR, upload_id)
    begin_routing()
    manifest = make_manifest(request_id_value=event_id, workflow="Vault deletion",
                             risk_score=None, metadata={"deleted_upload_id": upload_id})
    manifest["security_states"].pop("Heuristic Check Completed", None)
    manifest["badges"] = []
    save_manifest(manifest)
    operation.unlink(missing_ok=True)
    return manifest


def recover_deletions() -> None:
    for operation in (LOCAL_VAULT_DIR / ".operations").glob("ghost_*"):
        if UPLOAD_ID.fullmatch(operation.name) and re.fullmatch(r"delete_[0-9a-f]{32}", operation.read_text()):
            complete_deletion(operation.name)


@app.get("/api/vault")
async def vault_inventory(limit: int = Query(default=20, ge=1, le=100),
                          before: str | None = Query(default=None, pattern=UPLOAD_ID.pattern)) -> dict:
    items = await run_in_threadpool(list_uploads, LOCAL_VAULT_DIR, GHOSTED_OUTPUTS_DIR, limit=limit + 1, before=before)
    return {"items": items[:limit], "next_before": items[limit - 1]["request_id"] if len(items) > limit else None}


@app.delete("/api/vault/{upload_id}")
async def delete_upload(upload_id: str) -> dict:
    return await run_in_threadpool(run_workflow, delete_stored_upload, upload_id)


def delete_stored_upload(upload_id: str) -> dict:
    if not UPLOAD_ID.fullmatch(upload_id):
        raise HTTPException(404, "Upload not found")
    operation = marker(LOCAL_VAULT_DIR, upload_id)
    if operation.exists():
        if re.fullmatch(r"delete_[0-9a-f]{32}", operation.read_text()):
            return {"audit": complete_deletion(upload_id)}
        raise HTTPException(409, "Upload operation is pending")
    if not artifacts(LOCAL_VAULT_DIR, upload_id):
        raise HTTPException(404, "Upload not found")
    operation.parent.mkdir(mode=0o700, exist_ok=True)
    sync_directory(LOCAL_VAULT_DIR)
    atomic_write(operation, request_id("delete").encode("utf-8"))
    return {"audit": complete_deletion(upload_id)}


@app.get("/api/audit/latest")
async def latest_audit() -> dict[str, Any]:
    return read_latest_manifest()


@app.get("/api/audit/history")
async def get_audit_history(limit: int = Query(default=20, ge=1, le=100),
                            before: str | None = Query(default=None, max_length=160)) -> dict:
    return await run_in_threadpool(audit_history, limit=limit, before=before)


@app.get("/api/audit/{request_id_value}")
async def get_audit(request_id_value: str) -> dict[str, Any]:
    if request_id_value == "latest":
        return read_latest_manifest()

    if not re.fullmatch(r"[A-Za-z0-9_-]+", request_id_value):
        raise HTTPException(404, "Audit manifest not found")
    safe_id = request_id_value
    manifest_path = AUDIT_DIR / f"{safe_id}.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise HTTPException(status_code=404, detail="Audit manifest not found")
    try:
        return public_manifest(json.loads(manifest_path.read_text(encoding="utf-8")))
    except (ValueError, OSError, AttributeError) as exc:
        raise HTTPException(status_code=404, detail="Audit manifest unavailable") from exc


@app.get("/{full_path:path}")
async def frontend_fallback(full_path: str) -> FileResponse:
    if full_path.startswith(("api/", "local_vault", "audit_manifests", "ghosted_outputs")):
        raise HTTPException(status_code=404, detail="API route not found")
    return await index()
