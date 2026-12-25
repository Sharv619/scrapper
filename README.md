# Launchpad

A local-first application and AI security platform, currently implementing Phase 1 foundations: heuristic prompt checks, document analysis, local policy retrieval, explicit provider routing, and private structured audit records. Repository scanning is outside this phase.

## Run locally

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
# Generate a fresh operator token; this is not a provider credential.
export LAUNCHPAD_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn api.server:app --host 127.0.0.1 --port 8080 --workers 1
```

Open `http://127.0.0.1:8080`, enter your operator token, and click Connect. The browser keeps it in memory only. The Flutter client's Server screen also accepts an in-memory token. API, audit, OpenAPI/docs, and generated-file requests require `Authorization: Bearer <operator-token>`. An unconfigured API returns 503; missing or incorrect tokens return 401. Original uploads are never served. Authentication is a single-operator boundary, not user/tenant isolation. Use TLS if deliberately exposing the service beyond loopback; do not put tokens in URLs.

## Processing and residency

Local heuristic processing and lexical policy retrieval work without any cloud provider. An API key alone never enables external calls. To deliberately enable OpenRouter policy synthesis, set **both** `LAUNCHPAD_ALLOW_EXTERNAL=1` and `LAUNCHPAD_USE_OPENROUTER=1`, plus `OPENROUTER_API_KEY`. This sends the heuristically masked question and selected policy context to OpenRouter; masking cannot guarantee removal of all sensitive content. Provider requests ignore ambient proxies and reject redirects.

Optional image analysis uses `LAUNCHPAD_USE_OLLAMA_VISION=1`. `OLLAMA_BASE_URL` must be an HTTP loopback origin (default `http://127.0.0.1:11434`); remote endpoints are rejected. A loopback Ollama service and its model must themselves be trusted; Launchpad does not attest downstream behavior.

Audit residency reflects recorded request activity: `LOCAL_ONLY`, `EXTERNAL_TRANSFER` (including failed external attempts), `UNKNOWN` for old records, or `NO_ACTIVITY` before the first request. Transfer evidence includes provider, destination, payload byte count, and outcome, without payload text. Counts derive from recorded workflows; they are not autonomy or compliance scores. Prompt checks and visual masking are heuristics, not security or redaction guarantees.

## Data and limits

`LAUNCHPAD_DATA_DIR` selects the private data root (default repository root):

- `local_vault/`: uploaded originals, never HTTP-served.
- `ghosted_outputs/`: heuristic text/image outputs, authenticated downloads only.
- `audit_manifests/`: versioned workflow records and atomic latest-record mirror.

New files use mode 0600 and runtime directories 0700. Uploads default to 10 MiB (`LAUNCHPAD_MAX_UPLOAD_BYTES`); the request envelope allows an additional 64 KiB for multipart framing. Other API request bodies are capped at 64 KiB. Images above 16 million pixels do not generate visual previews. No retention/deletion scheduler or at-rest encryption is provided yet; the operator owns storage permissions, backups, and deletion.

Upload JSON contains structural classifications and detected tokens, not document text or entity values. Audit metadata uses an allowlist and omits prompts, answers, filenames, filesystem paths, and provider error bodies. Old manifests remain on disk but API reads suppress their sensitive fields and mark routing unknown.

## Architecture and tests

`api/server.py` composes routes. `api/access.py` enforces authentication and body bounds. `api/services/` contains security heuristics, document processing, policy retrieval/providers, routing evidence, audit persistence, and atomic storage. See [AGENTS.md](AGENTS.md) and [PRD.md](PRD.md).

```bash
python -m pytest -q
python -m compileall -q api
cd flutter_app && flutter test
```

Tests isolate storage, use synthetic fixtures and mocked providers, and require no real credentials or external services. GitHub Actions checks Python 3.11/3.12 and the Flutter widget test. The policy corpus builder is an explicit operator tool that downloads public policy documents; it is not run automatically or in tests.
