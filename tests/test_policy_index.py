import asyncio
import json

import pytest

from api import server
from api.services import policy
from tools import build_policy_corpus as builder


def test_bundled_build_and_answer_without_network(tmp_path, monkeypatch):
    path = tmp_path / "chunks.json"
    monkeypatch.setattr(builder, "CHUNKS_PATH", path)
    monkeypatch.setattr(policy, "POLICY_INDEX_PATH", path)
    monkeypatch.setattr(builder, "provider_open", lambda *a, **k: pytest.fail("offline build used network"))
    documents, chunks = builder.build_index()
    assert documents == 16 and chunks >= documents
    index = json.loads(path.read_text())
    assert index["schema_version"] == 1
    assert policy.policy_status()["rag_enabled"]
    result = asyncio.run(server.chat(server.ChatRequest(message="commercially available AI products privacy")))
    assert result["chat_mode"] == "policy_lexical_rag"
    assert any(source["source_id"] == "oaic-commercial-ai-products" for source in result["rag_sources"])
    index_ids = {chunk["id"] for chunk in index["chunks"]}
    for source in result["audit"]["rag_sources"]:
        assert source["chunk_id"] in index_ids
        assert len(source["source_version"]) == 64
        assert "excerpt" not in source


@pytest.mark.parametrize("payload,state", [
    (None, "missing"), ('{"documents":0,"chunks":[]}', "empty"), ("[1]", "invalid"),
    ('{"schema_version":2,"documents":0,"chunks":[]}', "invalid"),
    ('{"documents":1,"chunks":[{"text":[]}] }', "invalid"),
])
def test_index_readiness_checks_content(payload, state):
    if payload is not None:
        policy.POLICY_INDEX_PATH.write_text(payload)
    assert policy.policy_status()["policy_index_state"] == state
    assert not policy.policy_status()["rag_enabled"]
    result = policy.query_policy_companion("privacy")
    assert result["sources"] == []
    assert state in result["error"]


def test_failed_refresh_preserves_previous_index(tmp_path, monkeypatch):
    path = tmp_path / "chunks.json"
    monkeypatch.setattr(builder, "CHUNKS_PATH", path)
    builder.build_index()
    before = path.read_bytes()
    calls = []

    def fail_second(source, timeout):
        calls.append(source["slug"])
        if len(calls) == 2:
            raise OSError("synthetic offline publisher")
        return "Synthetic policy passage. " * 25

    monkeypatch.setattr(builder, "refresh_source", fail_second)
    with pytest.raises(OSError, match="synthetic offline publisher"):
        builder.build_index(refresh=True)
    assert len(calls) == 2 and path.read_bytes() == before
