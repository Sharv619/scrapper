# Launchpad contributor instructions

## Scope and architecture

Launchpad is a local-first application and AI security platform. Phase 1 covers private processing, explicit routing, structured audit events and modular services. Phase 2 adds offline policy search, bounded audit and vault operations, and an optional private archive export. Do not add repository scanning or mandatory cloud services without a separately authorized phase.

`api/server.py` owns HTTP schemas and orchestration; services must not import it. `api/config.py` owns paths/static rules. Authentication/body limits live in `api/access.py`; do not move them behind multipart/JSON parsing. `services/security.py` owns heuristics; `documents.py` owns private analysis/public projections; `policy.py` and `http.py` own provider traffic; `routing.py` owns request-scoped transfer evidence; `audit.py` and `storage.py` own safe persistence. Web UI lives in `static/`; Flutter client in `flutter_app/`.

## Security boundaries

- Default to local processing. A configured provider key must never activate egress. Preserve both external environment gates, per-request public policy consent, durable intent before sending, and loopback-only Ollama validation. Private archive content stays on the local retrieval path.
- Record actual transfer attempts, including failures before local fallback. Never infer residency solely from the final answer provider. Reject provider redirects and ambient proxies.
- All API/audit/generated-file/docs requests need a bearer token. Fail closed when the operator token is absent. Never place tokens in URLs or persistent browser/client storage. Originals are never HTTP-served.
- Do not return document text, raw entities, prompts, answers or error bodies in audit metadata. Use allowlists and safe legacy projections. Protected previews are heuristic; never call them guaranteed redaction.
- Bound streamed bodies, uploaded bytes and decoded image sizes. Preserve atomic replacement, mode 0600 files and 0700 data directories. One worker is supported; paired audit writes are not a cross-file transaction or tamper-proof ledger.
- Keep runtime data out of Git. Respect existing local changes and credentials; do not print secrets or use personal data in fixtures.

## Testing rules

Before changes, run `python -m pytest -q` and record the commit/results. After changes run the full backend suite and `python -m compileall -q api`. For Flutter changes run `flutter test` where the SDK is available; explicitly report unavailable tooling and CI status. CI runs Python 3.11/3.12 and Flutter.

Tests must isolate storage in temporary directories, mock provider HTTP calls, use synthetic identifiers and placeholder keys, and make no external calls. Test both security denial cases and authenticated legitimate controls. Cover failed external attempts as well as successful ones. For persistence changes test failure recovery and concurrent complete JSON writes. Do not weaken security controls to make legacy expectations pass; document intentional contract changes in PRD/README.
