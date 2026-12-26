import asyncio
from io import BytesIO
import json
from threading import Event

import httpx
import pytest
from PIL import Image

from api import server
from api.services import audit, documents, policy
from api.services.vault import marker, recover_uploads

HEADERS = {"Authorization": "Bearer synthetic-test-token"}


def request(method, path, **kwargs):
    async def call():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server.app), base_url="http://test") as client:
            return await client.request(method, path, **kwargs)
    return asyncio.run(call())


def upload(name, content, mime):
    return request("POST", "/api/vision/ghost", headers=HEADERS, files={"file": (name, content, mime)})


def seed_policy():
    policy.POLICY_INDEX_PATH.write_text(json.dumps({"documents": 1, "chunks": [
        {"title": "Synthetic policy", "text": "Privacy guidance for synthetic data."},
    ]}))


def test_vault_inventory_deletes_original_and_generated_assets():
    assert request("GET", "/api/vault").status_code == 401
    first = upload("synthetic_private_name.txt", b"Synthetic text", "text/plain").json()
    second = upload("next.txt", b"More synthetic text", "text/plain").json()
    listing = request("GET", "/api/vault?limit=1", headers=HEADERS).json()
    assert len(listing["items"]) == 1 and listing["next_before"]
    page = request("GET", "/api/vault", params={"before": listing["next_before"]}, headers=HEADERS).json()
    assert {listing["items"][0]["request_id"], page["items"][0]["request_id"]} == {
        first["request_id"], second["request_id"],
    }
    url = f"/api/vault/{first['request_id']}"
    assert request("DELETE", url).status_code == 401
    deleted = request("DELETE", url, headers=HEADERS)
    assert deleted.status_code == 200
    assert deleted.json()["audit"]["metadata"] == {"deleted_upload_id": first["request_id"]}
    assert "synthetic_private_name" not in deleted.text
    assert not list(server.LOCAL_VAULT_DIR.glob(f"{first['request_id']}_*"))
    assert request("GET", first["ghosted_output_path"], headers=HEADERS).status_code == 404
    assert request("GET", first["audit_url"], headers=HEADERS).status_code == 200
    history = request("GET", "/api/audit/history?limit=1", headers=HEADERS).json()
    assert history["items"][0]["workflow"] == "Vault deletion"
    next_page = request("GET", "/api/audit/history", params={"before": history["next_before"]}, headers=HEADERS).json()
    assert len(next_page["items"]) == 2


@pytest.mark.parametrize("name,data,mime", [
    ("bad.png", b"not an image", "image/png"), ("file.pdf", b"%PDF synthetic", "application/pdf"),
    ("binary.txt", b"\xff\x00", "text/plain"),
])
def test_invalid_upload_never_persists(name, data, mime):
    assert upload(name, data, mime).status_code == 415
    assert not list(server.LOCAL_VAULT_DIR.iterdir())
    assert audit.audit_count() == 0


def test_malformed_vision_result_falls_back_without_leaking(monkeypatch):
    monkeypatch.setenv("LAUNCHPAD_USE_OLLAMA_VISION", "1")
    monkeypatch.setattr(documents, "provider_open", lambda *a, **k: BytesIO(json.dumps({"message": {
        "content": '{"text": "synthetic provider body", "confidence": "synthetic secret"}',
    }}).encode()))
    buffer = BytesIO()
    Image.new("RGB", (200, 200), "white").save(buffer, "JPEG")
    result = upload("sample.jpg", buffer.getvalue(), "image/jpeg")
    assert result.status_code == 200
    assert "synthetic provider body" not in result.text and "synthetic secret" not in result.text
    assert result.json()["audit"]["routing"]["transfers"][0]["outcome"] == "failed"


def test_restart_reconciles_partial_upload_and_deletion():
    rid = "ghost_" + "a" * 32
    operation = marker(server.LOCAL_VAULT_DIR, rid)
    operation.parent.mkdir()
    operation.write_bytes(b"upload")
    original = server.LOCAL_VAULT_DIR / f"{rid}_upload.txt"
    preview = server.GHOSTED_OUTPUTS_DIR / f"{rid}_upload.ghosted.txt"
    original.write_bytes(b"partial")
    preview.write_bytes(b"partial")
    recover_uploads(server.LOCAL_VAULT_DIR, server.GHOSTED_OUTPUTS_DIR, server.AUDIT_DIR)
    assert not any(path.exists() for path in (original, preview, operation))
    event_id = "delete_" + "b" * 32
    operation.write_text(event_id)
    preview.write_bytes(b"partial delete")
    server.recover_deletions()
    assert not preview.exists() and not operation.exists()
    assert audit.read_latest_manifest()["request_id"] == event_id


def test_external_is_per_request_and_intent_exists_before_transport(monkeypatch):
    seed_policy()
    monkeypatch.setenv("LAUNCHPAD_ALLOW_EXTERNAL", "1")
    monkeypatch.setenv("LAUNCHPAD_USE_OPENROUTER", "1")
    seen = []

    def open_provider(req, timeout):
        seen.append(audit.read_latest_manifest())
        return BytesIO(b'{"choices":[{"message":{"content":"Synthetic answer"}}]}')

    monkeypatch.setattr(policy, "provider_open", open_provider)
    local = request("POST", "/api/chat", headers=HEADERS, json={"message": "privacy"}).json()
    assert local["chat_mode"] == "policy_lexical_rag" and not seen
    sent = request("POST", "/api/chat", headers=HEADERS, json={"message": "privacy", "allow_external": True}).json()
    assert len(seen) == 1
    assert seen[0]["request_id"] == sent["request_id"]
    assert seen[0]["event_type"] == "transfer.pending"
    assert seen[0]["data_residency"] == "EXTERNAL_TRANSFER"
    assert seen[0]["routing"]["transfers"][0]["outcome"] == "attempted"
    assert sent["audit"]["event_type"] == "workflow.completed"


def test_failed_intent_write_prevents_send(monkeypatch):
    seed_policy()
    monkeypatch.setenv("LAUNCHPAD_ALLOW_EXTERNAL", "1")
    monkeypatch.setenv("LAUNCHPAD_USE_OPENROUTER", "1")
    calls = []
    monkeypatch.setattr(policy, "provider_open", lambda *a, **k: calls.append(a))

    def unavailable(*args):
        raise OSError("synthetic persistence error")

    monkeypatch.setattr(policy, "persist_external_intent", unavailable)
    result = request("POST", "/api/chat", headers=HEADERS, json={"message": "privacy", "allow_external": True}).json()
    assert not calls
    assert result["audit"]["routing"]["transfers"][0]["outcome"] == "not_sent"
    assert result["audit"]["data_residency"] == "LOCAL_ONLY"


def test_archive_remains_local_and_audit_hides_passages(tmp_path, monkeypatch):
    monkeypatch.setenv("LAUNCHPAD_ALLOW_EXTERNAL", "1")
    monkeypatch.setenv("LAUNCHPAD_USE_OPENROUTER", "1")
    archive = tmp_path / "archive.json"
    archive.write_text(json.dumps({"schema_version": 1, "chunks": [
        {"id": "synthetic private filename", "text": "The synthetic archive mentions nebula recordings."},
    ]}))
    monkeypatch.setenv("LAUNCHPAD_ARCHIVE_INDEX", str(archive))
    calls = []
    monkeypatch.setattr(policy, "provider_open", lambda *a, **k: calls.append(a))
    result = request("POST", "/api/chat", headers=HEADERS, json={
        "message": "nebula", "mode": "archive", "allow_external": True,
    }).json()
    assert result["chat_mode"] == "archive_lexical" and not calls
    assert "nebula recordings" in result["answer"]
    assert "nebula" not in json.dumps(result["audit"])
    assert "synthetic private filename" not in json.dumps(result)
    assert request("GET", "/api/archive/status", headers=HEADERS).json()["state"] == "ready"


def test_slow_chat_does_not_block_status(monkeypatch):
    started, release = Event(), Event()

    def waiting(*args, **kwargs):
        started.set()
        if not release.wait(5):
            raise RuntimeError("test did not release provider")
        return {"available": False, "sources": []}

    monkeypatch.setattr(server, "query_policy_companion", waiting)

    async def check():
        task = asyncio.create_task(server.chat(server.ChatRequest(message="privacy")))
        try:
            assert await asyncio.to_thread(started.wait, 2)
            assert (await asyncio.wait_for(server.status(), 1))["audit_count"] == 0
        finally:
            release.set()
            await task

    asyncio.run(check())


def test_interrupted_external_attempt_remains_in_history(monkeypatch):
    seed_policy()
    monkeypatch.setenv("LAUNCHPAD_ALLOW_EXTERNAL", "1")
    monkeypatch.setenv("LAUNCHPAD_USE_OPENROUTER", "1")

    class InterruptedRequest(BaseException):
        pass

    def interrupt(*args, **kwargs):
        raise InterruptedRequest()

    monkeypatch.setattr(policy, "provider_open", interrupt)
    with pytest.raises(InterruptedRequest):
        server.process_chat(server.ChatRequest(message="privacy", allow_external=True))
    event = audit.audit_history(limit=20)["items"][0]
    assert event["event_type"] == "transfer.pending"
    assert event["data_residency"] == "EXTERNAL_TRANSFER"
    assert audit.routing_counts()["external"] == 1
    assert "privacy" not in json.dumps(event)
