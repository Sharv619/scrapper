# Launchpad PRD — Phase 1

See the [Phase 2 PRD](docs/phase-2-prd.md) and [release checklist](docs/release-readiness.md) for the current release scope.

## Objective and scope

Evolve the demo into a local-first application and AI security platform. Phase 1 establishes truthful routing evidence, private data handling, modular services, and repeatable tests. Repository scanning, agents performing autonomous remediation, multi-tenant accounts, cloud hosting, and new cloud dependencies are excluded.

## User workflows

A single operator starts the service on loopback with a generated API token, enters that token in the web or Flutter client, and can score prompts, retrieve local policy guidance, analyze uploads, inspect private audit records, and download protected generated previews. Basic workflows must work when all model services are offline.

The phone browser uses a single HTTPS origin for the shell, API, and generated assets. The operator sees separate states for connection required, invalid token, host unavailable, and connected. The browser clears its token and private view on disconnect or reload. Preview downloads require the same authorization as uploads and use no credentials in URLs.

## Requirements

1. Default processing is local. Provider credentials alone must not enable external processing. OpenRouter synthesis requires both `LAUNCHPAD_ALLOW_EXTERNAL=1` and `LAUNCHPAD_USE_OPENROUTER=1`. Optional Ollama vision permits HTTP loopback origins only. Provider redirects and inherited proxies are disabled.
2. Each completed workflow writes schema-versioned audit evidence. Record provider selection, transfers attempted/completed/failed, destination, external flag, and serialized payload bytes. Failed external calls followed by local fallback remain `EXTERNAL_TRANSFER`; never silently relabel them local. A recorded attempt is conservative evidence of possible transmission, not proof of remote receipt or deletion.
3. Derive residency and workflow counts from evidence. Legacy records return `UNKNOWN`; startup returns `NO_ACTIVITY`. Do not report a fixed autonomy score, sovereignty guarantee, or compliance certification. Heuristic risk labels describe checks, not proof of safety.
4. Require bearer authentication for every API, audit, documentation, and generated-output request. Missing server token fails closed with 503; invalid client token returns 401. Public shell/assets contain no private data. Remove wildcard CORS. Originals remain inaccessible over HTTP.
5. Bound request bodies before parsing, including chunked requests. Bound file reads to the configured maximum plus one byte before persistence. Default upload maximum: 10 MiB; multipart framing allowance: 64 KiB; other API bodies: 64 KiB. Empty uploads return 400; oversized requests/files return 413. Limit decoded image previews to 16 million pixels.
6. Upload JSON must omit raw document text, unmasked entity values, and model-generated document descriptions. Return classifications and detected tokens only. Original filenames are replaced with opaque request-scoped names. Protected generated outputs remain heuristic and may contain sensitive material.
7. Audit metadata must exclude prompts, answers, payload snippets, document contents, original filenames, paths, entity values, and exception bodies. Store only fixed classification fields, pattern identifiers, mode and redaction counts. Expose legacy records through a safe projection.
8. Persist files using same-directory temporary files, flush/fsync, atomic replacement, and private permissions. Serialize the per-record/latest pair within one process. Each file is atomic; the pair is not a transaction. A crash between replacements can leave latest pointing to the previous complete event. Deploy one worker; audit storage is not an append-only or tamper-evident ledger.
9. Keep existing endpoint methods and response containers where safe. Intentional changes: authentication, evidence-derived routing, `autonomy_score: null`, no raw analysis fields, opaque filenames, reduced audit metadata, protected downloads, and no fabricated startup security state. Uploads report stored, preview available, or mask applied. Blocked prompts and requests with no matching policy passage produce empty source lists.

## Architecture

- `api/server.py`: request schemas, route composition, workflow orchestration, static shell.
- `api/access.py`: ASGI authentication and streamed body bounds before parsers.
- `api/config.py`: paths and static heuristic definitions.
- `api/services/security.py`: deterministic prompt/PII heuristics.
- `api/services/documents.py`: local extraction, bounded visual previews, public analysis projection.
- `api/services/policy.py`: lexical retrieval and explicitly enabled synthesis.
- `api/services/http.py`: nonredirecting provider client without ambient proxy use.
- `api/services/routing.py`: request-context transfer evidence and provider policy.
- `api/services/audit.py`: structured events, metadata allowlist, historical projection, counts.
- `api/services/storage.py`: private atomic file persistence.

## API contracts

| Method | Path | Behavior |
| --- | --- | --- |
| GET | `/` | Public application shell; token entry |
| GET | `/api/status` | Recorded workflow metrics, readiness, latest state |
| POST | `/api/chat` | Heuristic check, local retrieval or opted-in provider, audit |
| POST | `/api/security/score` | Local heuristic score and audit |
| POST | `/api/vision/ghost` | Bounded local upload, safe analysis metadata, protected outputs |
| GET | `/api/audit/latest` | Latest safe event or no-activity state |
| GET | `/api/audit/{request_id}` | Exact identifier lookup, safe legacy projection |
| GET | `/api/archive/status` | Compatibility alias for policy readiness |
| GET | `/api/policy/status` | Local index/provider readiness |
| GET | `/ghosted_outputs/{filename}` | Authenticated generated file download |

All paths except shell/static assets require the operator token. No API sends original uploaded files to external providers in this phase.

## Acceptance and verification

Tests use temporary directories, synthetic data and mocked provider transport. Cover unauthenticated and authenticated HTTP paths, absent token configuration, upload boundaries and chunked bodies, sensitive-field exclusion, default local behavior despite provider key presence, explicit external success/failure, blocked prompt no-send, remote Ollama rejection, request-context isolation, concurrent writes, and interrupted atomic replacement. GitHub Actions runs the backend suite on Python 3.11 and 3.12 plus the existing Flutter widget test.

Baseline at `e73a278`: seven backend tests passed. PR #1 was already merged when inspected; its sole code change documents HTML refresh behavior in the policy builder. Baseline Flutter execution was unavailable because the SDK was not installed.

## Limits and next phases

Single-operator bearer access is not tenant isolation. Heuristic masking may miss PII; operator opt-in is not a guarantee of lawful data transfer. Loopback providers and the host filesystem are trusted. No at-rest encryption, retention automation, provider attestation, crash-safe cross-file transaction, or tamper-evident ledger is claimed. Add stronger document redaction, user isolation and lifecycle controls in later phases based on separate requirements. Do not add repository scanning during Phase 1.
