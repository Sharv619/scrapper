import pytest
from api import server
from api.services import audit, documents, policy


@pytest.fixture(autouse=True)
def isolated_runtime(tmp_path, monkeypatch):
    for module in (server, audit, documents):
        for name, folder in [('AUDIT_DIR', 'audit'), ('LOCAL_VAULT_DIR', 'vault'), ('GHOSTED_OUTPUTS_DIR', 'outputs')]:
            path = tmp_path / folder
            path.mkdir(exist_ok=True)
            if hasattr(module, name):
                monkeypatch.setattr(module, name, path)
        if hasattr(module, 'LATEST_MANIFEST'):
            monkeypatch.setattr(module, 'LATEST_MANIFEST', tmp_path / 'audit' / 'reasoning_manifest.json')
    monkeypatch.setattr(policy, 'POLICY_INDEX_PATH', tmp_path / 'chunks.json')
    monkeypatch.setenv('LAUNCHPAD_API_TOKEN', 'synthetic-test-token')
    monkeypatch.setenv('LAUNCHPAD_ALLOW_EXTERNAL', '0')
    monkeypatch.setenv('LAUNCHPAD_USE_OPENROUTER', '0')
    monkeypatch.setenv('LAUNCHPAD_USE_OLLAMA_VISION', '0')
    monkeypatch.setattr(policy, 'openrouter_api_key', lambda: 'synthetic-provider-key')
