from __future__ import annotations
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from api.config import (AUDIT_DIR, FLUTTER_WEB_DIR, FRONTEND_DIR, GHOSTED_OUTPUTS_DIR, LOCAL_VAULT_DIR, PII_RISK_WEIGHTS, POLICY_INDEX_PATH, RAG_SOURCES, WORKFLOW_COPY)
from api.services.security import (badges, classify_risk, detect_sensitive_types, ghost_text, route_decision, score_content, secure_filename, security_badges)
from api.services.documents import (classify_document, extract_document_entities, analyze_document_like_backpocket, create_redacted_image_preview, is_image_upload, public_document_analysis)
from api.services.policy import (openrouter_api_key, policy_status, query_policy_companion)
from api.services.audit import (audit_count, make_manifest, public_manifest, read_latest_manifest, request_id, routing_counts, save_manifest, vault_file_count)
from api.services.storage import atomic_write
from api.access import AccessBoundary
from api.services.routing import begin_routing, routing_snapshot, external_enabled

for directory in (LOCAL_VAULT_DIR, GHOSTED_OUTPUTS_DIR, AUDIT_DIR):
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)

class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)


class ScoreRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=6000)


app = FastAPI(title="Launchpad Phone Demo", version="0.1.0")
app.add_middleware(AccessBoundary)

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")
if FLUTTER_WEB_DIR.exists():
    app.mount("/flutter", StaticFiles(directory=FLUTTER_WEB_DIR, html=True), name="flutter")
@app.get('/ghosted_outputs/{filename}')
async def generated_file(filename: str):
    path = (GHOSTED_OUTPUTS_DIR / filename).resolve()
    if path.parent != GHOSTED_OUTPUTS_DIR.resolve() or not path.is_file() or path.is_symlink():
        raise HTTPException(404, 'Generated file not found')
    return FileResponse(path)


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
    counts = routing_counts()
    return {
        "workflows": workflow_tiles(latest),
        "audit_count": audit_count(),
        "latest_risk_score": latest.get("risk_score", 8),
        "latest_request_id": latest.get("request_id", "demo_bootstrap"),
        "security_states": latest.get("security_states", {}),
        "badges": latest.get("badges", badges()),
        "system_metrics": {
            "autonomy_score": None,
            "local_decisions": counts["local"],
            "cloud_decisions": counts["external"],
            "unknown_decisions": counts["unknown"],
            "vault_files": vault_file_count(),
            "policy_index_ready": policy["policy_index_exists"],
            "indexed_policy_documents": policy["indexed_documents"],
            "indexed_policy_chunks": policy["indexed_chunks"],
            "openrouter_ready": external_enabled() and os.getenv("LAUNCHPAD_USE_OPENROUTER", "0") == "1" and bool(openrouter_api_key()),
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
        policy_result = query_policy_companion(policy_query)
        if policy_result["available"]:
            answer = policy_result["answer"]
        else:
            answer = (
                "Heuristic check completed. Policy RAG is not fully online, so this stayed "
                "in guarded local fallback. Build the Australian AI policy corpus "
                "to enable source-backed guidance."
            )

    rag_sources = policy_result["sources"] or RAG_SOURCES[:3]
    provider = (
        "openrouter-policy-rag"
        if policy_result.get("mode") == "policy_openrouter_rag"
        else "local-policy-rag"
        if policy_result.get("available")
        else "local-heuristics"
    )
    embedding_model = (
        "lexical-policy-index"
        if policy_result.get("available")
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
        "routing_decision": {**routing_snapshot(provider), "destination": provider},
        "chat_mode": policy_result.get("mode", "guarded_fallback"),
        "policy_available": policy_result.get("available", False),
        "archive_available": policy_result.get("available", False),
        "badges": manifest["badges"],
        "audit": manifest,
    }


@app.post("/api/vision/ghost")
async def ghost_vision(file: UploadFile = File(...)) -> dict[str, Any]:
    begin_routing()
    limit = int(os.getenv('LAUNCHPAD_MAX_UPLOAD_BYTES', '10485760'))
    content = await file.read(limit + 1)
    if len(content) > limit:
        raise HTTPException(413, 'Uploaded file too large')
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")

    rid = request_id("ghost")
    safe_name = "upload" + Path(secure_filename(file.filename or "upload.bin")).suffix[:10]
    vault_name = f"{rid}_{safe_name}"
    vault_path = LOCAL_VAULT_DIR / vault_name
    atomic_write(vault_path, content)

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
    atomic_write(output_path, ghosted_preview.encode('utf-8'))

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
        "content_type": file.content_type or "application/octet-stream",
        "document_analysis": public_document_analysis(document_analysis),
        "risk_level": risk_level,
        "routing_decision": routing,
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
        "ghosted_output_preview": "Document text retained locally. Detected tokens: " + " ".join(re.findall(r"<[A-Z_]+_[a-f0-9]+>", ghosted_preview)),
        "document_analysis": public_document_analysis(document_analysis),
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

    if not re.fullmatch(r"[A-Za-z0-9_-]+", request_id_value):
        raise HTTPException(404, "Audit manifest not found")
    safe_id = request_id_value
    manifest_path = AUDIT_DIR / f"{safe_id}.json"
    if not manifest_path.exists():
        raise HTTPException(status_code=404, detail="Audit manifest not found")
    return public_manifest(json.loads(manifest_path.read_text(encoding="utf-8")))


@app.get("/{full_path:path}")
async def frontend_fallback(full_path: str) -> FileResponse:
    if full_path.startswith(("api/", "local_vault", "audit_manifests", "ghosted_outputs")):
        raise HTTPException(status_code=404, detail="API route not found")
    return await index()
