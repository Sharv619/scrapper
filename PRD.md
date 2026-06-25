# Launchpad Phone Demo PRD

## 1. Overview

Launchpad is a mobile-first local demo that shows a sovereign AI security workflow on a phone. It combines document/image ghosting, prompt firewall scoring, local archive RAG chat, and a visible audit trail into one FastAPI-served web app.

The demo is designed for a short live showcase. It prioritizes reliability, single-URL access, and clear proof that sensitive inputs stay local.

## 2. Product Goals

1. Provide a phone-ready command center for four security workflows:
   - Ghost Vision Mask
   - Prompt Firewall
   - Sovereign Audit Trail
   - Hybrid-Sovereign Proxy
2. Show live trust states:
   - Security Verified
   - Prompt Injection Blocked
   - LOCAL_ONLY
   - Ghosted
3. Demonstrate local archive RAG using the `sharvilak_writes` `chat_consciousness.py` stack when Ollama is running.
4. Demonstrate document/image ghosting while confirming originals remain in `local_vault/`.
5. Serve frontend and backend from one local FastAPI app to avoid CORS and dual-tunnel failures.

## 3. Reference Systems

Launchpad uses three local projects as reference points:

- BackPocket OS: local-first, zero-cloud posture and localhost-only AI assumptions.
- Network Guardian AI: security telemetry dashboard, risk score, and prompt/firewall framing.
- sharvilak_writes: private archive RAG, source-cited local retrieval, and `chat_consciousness.py`.

## 4. Target Users

Primary users:
- Hackathon judges or demo viewers opening the app on a phone.
- The presenter running a local live demo.

Secondary users:
- Developers inspecting how the security workflow maps to API responses and audit manifests.

## 5. Core User Stories

1. As a viewer, I can open one phone URL and see a command center with all four workflows.
2. As a presenter, I can send a chat prompt and show that it is security-scored, optionally ghosted, and audited.
3. As a presenter, I can ask an archive question and show local Ollama RAG sources from `sharvilak_writes`.
4. As a presenter, I can upload a file and show detected sensitive types plus a ghosted output preview.
5. As a viewer, I can open an audit drawer and inspect the latest `reasoning_manifest.json`.
6. As a presenter, I can trigger prompt injection detection and show `Prompt Injection Blocked`.

## 6. Functional Requirements

### 6.1 Command Center

The command center must:
- Display four workflow tiles.
- Display latest risk score.
- Display audit count.
- Display autonomy score.
- Display local vault file count.
- Display global security badges.
- Render properly on phone and desktop viewports.

### 6.2 Consciousness Chat

The chat screen must:
- Accept user text prompts.
- POST prompts to `/api/chat`.
- Show assistant response.
- Show `Security Verified` or `LOCAL_ONLY` state.
- Show ghosted prompt preview.
- Show top RAG sources.
- Update the audit manifest after each request.

When `LAUNCHPAD_USE_ARCHIVE_RAG=1` and Ollama is available, chat must query the `sharvilak_writes` archive RAG path.

When archive RAG is unavailable, chat must return a local fallback response and still write an audit manifest.

### 6.3 Prompt Firewall

The prompt firewall must:
- Score text with local heuristics.
- Detect prompt injection patterns such as:
  - "ignore previous instructions"
  - "system prompt"
  - "developer message"
  - "jailbreak"
  - "exfiltrate"
- Return `Prompt Injection Blocked` when unsafe patterns are found.
- Persist risk metadata to an audit manifest.

### 6.4 Ghost Vision

The upload screen must:
- Accept document or image uploads.
- Store original files in `local_vault/`.
- Detect sensitive types from text, filename, and MIME type.
- Produce a ghosted preview in the API response.
- Write ghosted output metadata to `ghosted_outputs/`.
- Confirm the original stayed local.
- Persist upload metadata to the audit trail.

### 6.5 Audit Trail

The audit trail must:
- Expose latest manifest through `/api/audit/latest`.
- Expose request-specific manifests through `/api/audit/{request_id}`.
- Display timestamp, provider, embedding model, data residency, risk score, badges, and top sources.
- Keep the latest manifest mirrored as `audit_manifests/reasoning_manifest.json`.

### 6.6 Demo Hosting

The app must:
- Run on `localhost:8080`.
- Serve frontend and API from one FastAPI process.
- Support a single tunnel with `ngrok http 8080`.
- Use relative frontend API calls.

## 7. API Requirements

Required endpoints:

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/` | Serve mobile-first frontend |
| GET | `/api/status` | Dashboard workflow and metric state |
| POST | `/api/chat` | Prompt firewall plus chat/RAG response |
| POST | `/api/vision/ghost` | Upload and ghost document/image |
| POST | `/api/security/score` | Score content for injection and sensitive data |
| GET | `/api/audit/latest` | Latest audit manifest |
| GET | `/api/audit/{request_id}` | Specific audit manifest |
| GET | `/api/archive/status` | Archive RAG/Ollama readiness |

## 8. Data Model

Each audit manifest should include:

- `request_id`
- `timestamp`
- `workflow`
- `risk_score`
- `provider`
- `embedding_model`
- `data_residency`
- `badges`
- `rag_sources`
- `security_states`
- `summary`
- `metadata`

All manifests must use `data_residency: LOCAL_ONLY`.

## 9. Non-Functional Requirements

### Reliability

- The command center and basic APIs must work even when Ollama is offline.
- Archive RAG must be optional and gated by `LAUNCHPAD_USE_ARCHIVE_RAG=1`.
- Long Ollama requests must use configurable timeout through `LAUNCHPAD_OLLAMA_TIMEOUT`.

### Privacy

- Uploaded originals must not be served publicly.
- The frontend must receive ghosted previews and metadata only.
- No cloud provider is required for the core demo.

### Performance

- Command center status should return quickly.
- `/api/status` should not perform slow Ollama probes on every refresh.
- Local RAG responses may take longer while models load.

### UX

- Mobile-first layout.
- Bottom tab navigation.
- Clear badge states.
- Audit drawer/modal accessible from any screen.
- No separate landing page.

## 10. Current Implementation

Implemented files:

- `api/server.py`: FastAPI API and static frontend host.
- `static/index.html`: Mobile-first app shell.
- `static/styles.css`: Responsive styling.
- `static/app.js`: UI state, API calls, canvas signal chart.
- `tests/test_server.py`: Endpoint behavior tests.

Runtime folders:

- `audit_manifests/`
- `ghosted_outputs/`
- `local_vault/`

## 11. Success Metrics

The demo is successful when:

1. A phone can open the app from one URL.
2. Command Center loads without CORS or second-server setup.
3. Chat requests produce badges, ghosted prompt preview, sources, and an audit manifest.
4. Archive RAG returns source-backed answers when Ollama is running.
5. Uploads show sensitive type detection and local vault confirmation.
6. Prompt injection text is visibly blocked.
7. The audit drawer shows `LOCAL_ONLY` data residency and current reasoning metadata.

## 12. Out Of Scope

- Production authentication.
- Persistent user accounts.
- Full OCR for images.
- Real provider routing.
- Flutter implementation.
- Cloud deployment.
- Public access to original uploaded files.

## 13. Known Risks

- Ollama model loading can be slow on first request.
- `ngrok` must be installed separately for phone tunneling.
- ChromaDB access to `sharvilak_writes` requires filesystem permissions outside the Launchpad folder.
- Current ghosting is heuristic and demo-oriented, not a replacement for production redaction.

## 14. Demo Runbook

Start Ollama:

```bash
ollama serve
```

Start Launchpad:

```bash
cd /home/lade/Hackathons/launchpad
LAUNCHPAD_USE_ARCHIVE_RAG=1 LAUNCHPAD_OLLAMA_TIMEOUT=120 uvicorn api.server:app --host 0.0.0.0 --port 8080
```

Expose to phone:

```bash
ngrok http 8080
```

Verify:

```bash
curl http://127.0.0.1:8080/api/status
curl "http://127.0.0.1:8080/api/archive/status?check_ollama=true"
```

