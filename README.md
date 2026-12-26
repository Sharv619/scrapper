# Launchpad

A local-first application and AI security platform, with heuristic prompt checks, private document previews, offline public policy retrieval, optional private archive search, and structured audit records.

## Run locally

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python -m tools.build_policy_corpus
# Generate a fresh operator token; this is not a provider credential.
export LAUNCHPAD_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn api.server:app --host 127.0.0.1 --port 8080 --workers 1
```

Open `http://127.0.0.1:8080` on the host, enter your operator token, and click Connect. Disconnect or reload to clear the browser session. The Flutter client's Server screen also accepts an in-memory token. API, audit, OpenAPI/docs, and generated-file requests require `Authorization: Bearer <operator-token>`. An unconfigured API returns 503, and missing or incorrect tokens return 401. Original uploads are never served. The token grants access to a single operator workspace.

## Open on a phone

1. Keep Uvicorn listening on `127.0.0.1:8080`. Run a TLS reverse proxy on the same host. Forward a single HTTPS origin, including `/`, `/static/`, `/api/`, and `/ghosted_outputs/`, to `http://127.0.0.1:8080`. Preserve the `Authorization` header and use a hostname and certificate your phone trusts.
2. On a phone that can reach that host, open its HTTPS URL and enter the operator token. Keep the demo on a trusted network. The connection carries the token and uploaded bytes from the phone to the host. The audit's `LOCAL_ONLY` status describes processing and provider routing from the Launchpad host.
3. Open Ghost, upload a synthetic image, and review or download the private preview. Check Audit for the corresponding event. Select Disconnect to clear the browser session. Downloads already saved to the phone remain there.

Keep both external opt-in flags unset for this walkthrough. Use UTF-8 text, PNG, or JPEG. Image masks and blurred previews need review before sharing. Vault files can be deleted with their previews from Ghost, and Audit lists past events. A copy you downloaded to the phone remains there.

## Policy index and private archive

`python -m tools.build_policy_corpus` reads the bundled extracted text from `policy_sources/`. It works offline after installation and needs no Ollama or PDF utilities. The index is written under `LAUNCHPAD_DATA_DIR` when set. If you previously built an index with the older tool, rebuild it to add versioned passage references.

Run `python -m tools.build_policy_corpus --refresh` to explicitly fetch the public catalog and rebuild. Refreshing the PDF requires `pdftotext`. If any download or parsing step fails, the last good index stays in place. Refresh never edits the bundled snapshots.

To enable **Private Archive**, use the Python environment that already has Chroma installed for `sharvilak_writes`. Stop archive index writers, then from the Launchpad checkout run `python -m tools.export_private_archive /path/to/knowledge_base/vector_db /private/path/archive.json`. The exporter reads a temporary copy of the `creative_archive` collection and disables Chroma telemetry. Set `LAUNCHPAD_ARCHIVE_INDEX=/private/path/archive.json` before starting Launchpad. The browser's Archive mode searches that export locally. Keep the export outside Git. The default install has no Chroma dependency.

See the [Phase 2 PRD](docs/phase-2-prd.md) and [release checklist](docs/release-readiness.md).

## Processing and residency

Local heuristic processing and lexical policy retrieval work without any cloud provider. An API key alone never enables external calls. To deliberately enable OpenRouter policy synthesis, set **both** `LAUNCHPAD_ALLOW_EXTERNAL=1` and `LAUNCHPAD_USE_OPENROUTER=1`, plus `OPENROUTER_API_KEY`. Each Public Policy request also needs consent through the checkbox or the JSON field `allow_external: true`. The app saves a transfer attempt before contacting the provider. This sends the heuristically masked question and selected policy context to OpenRouter; masking cannot guarantee removal of all sensitive content. Provider requests ignore ambient proxies and reject redirects.

Optional image analysis uses `LAUNCHPAD_USE_OLLAMA_VISION=1`. `OLLAMA_BASE_URL` must be an HTTP loopback origin (default `http://127.0.0.1:11434`); remote endpoints are rejected. A loopback Ollama service and its model must themselves be trusted; Launchpad does not attest downstream behavior.

Audit residency reflects recorded request activity: `LOCAL_ONLY`, `EXTERNAL_TRANSFER` (including failed external attempts), `UNKNOWN` for old records, or `NO_ACTIVITY` before the first request. Transfer evidence includes provider, destination, payload byte count, and outcome, without payload text. Counts derive from recorded workflows; they are not autonomy or compliance scores. Prompt checks and visual masking are heuristics, not security or redaction guarantees.

## Data and limits

`LAUNCHPAD_DATA_DIR` selects the private data root (default repository root):

- `local_vault/`: uploaded originals, never HTTP-served.
- `ghosted_outputs/`: heuristic text/image outputs, authenticated downloads only.
- `audit_manifests/`: versioned workflow records and atomic latest-record mirror.

New files use mode 0600 and runtime directories 0700. Uploads default to 10 MiB (`LAUNCHPAD_MAX_UPLOAD_BYTES`); the request envelope allows an additional 64 KiB for multipart framing. Other API request bodies are capped at 64 KiB. Images above 16 million pixels are rejected before storage. Operators can delete uploads and linked previews. There is no automatic retention scheduler or at-rest encryption; the operator owns storage permissions, backups, and deletion.

Upload JSON contains structural classifications and detected tokens, not document text or entity values. Audit metadata uses an allowlist and omits prompts, answers, filenames, filesystem paths, and provider error bodies. Old manifests remain on disk but API reads suppress their sensitive fields and mark routing unknown.

## Architecture and tests

`api/server.py` composes routes. `api/access.py` enforces authentication and body bounds. `api/services/` contains security heuristics, document processing, policy retrieval/providers, routing evidence, audit persistence, and atomic storage. See [AGENTS.md](AGENTS.md) and [PRD.md](PRD.md).

```bash
pip install -r requirements-dev.txt
python -m pytest -q
python -m compileall -q api
cd flutter_app && flutter test
```

Tests isolate storage, use synthetic fixtures and mocked providers, and require no real credentials or external services. GitHub Actions checks Python 3.11/3.12 and the Flutter widget test. The policy corpus builder runs offline by default.

## Pull request receipts

Install the open-source [GitHub CLI](https://cli.github.com/) and set up its GitHub access. From the repository root, run `python -m tools.capture_pr 1` to fetch PR status, commit IDs, changed-file stats, and check outcomes. The command replaces the local receipt in `.launchpad/pr_receipts/` atomically after a successful fetch. It runs on demand and is separate from the application and its audit trail.

[PR #1 handoff and next milestone](docs/reviews/pr-1.md)
