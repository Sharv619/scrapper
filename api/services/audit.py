"""Versioned audit records contain evidence and classifications, never input/output bodies."""
from datetime import datetime, timezone
import json
import threading
import uuid
from api.config import AUDIT_DIR, LATEST_MANIFEST, LOCAL_VAULT_DIR
from .storage import atomic_write
from .routing import routing_snapshot
from .security import badges

_lock = threading.Lock()
_ALLOWED_METADATA = {'detected_sensitive_types', 'injection_matches', 'risk_level', 'redaction_boxes', 'policy_mode', 'preview_status'}


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def request_id(prefix):
    return f'{prefix}_{uuid.uuid4().hex}'


def sanitized_metadata(metadata):
    return {key: value for key, value in (metadata or {}).items() if key in _ALLOWED_METADATA}


def make_manifest(*, request_id_value, workflow, risk_score, blocked=False, ghosted=False,
                  summary='', metadata=None, provider='local-heuristics', embedding_model='none'):
    return {
        'schema_version': 1, 'event_type': 'workflow.completed',
        'request_id': request_id_value, 'timestamp': now_iso(), 'workflow': workflow,
        'risk_score': risk_score, 'provider': provider, 'embedding_model': embedding_model,
        'data_residency': 'LOCAL_ONLY', 'routing': routing_snapshot(provider),
        'badges': badges(blocked=blocked, ghosted=ghosted), 'rag_sources': [],
        'security_states': {'Heuristic Check Completed': True, 'Prompt Injection Blocked': blocked,
                            'LOCAL_ONLY': True, 'Ghosted': ghosted},
        'summary': 'Workflow completed', 'metadata': sanitized_metadata(metadata),
    }


def public_manifest(manifest):
    # Never re-expose raw payloads in historical pre-Phase-1 records.
    if manifest.get('schema_version') != 1:
        return {'schema_version': 0, 'request_id': manifest.get('request_id'),
                'data_residency': 'UNKNOWN', 'summary': 'Legacy record; routing was not recorded',
                'badges': [], 'security_states': {}, 'metadata': {}, 'rag_sources': []}
    return manifest


def save_manifest(manifest):
    routing = manifest.get('routing') or routing_snapshot(manifest['provider'])
    manifest['routing'] = routing
    manifest['data_residency'] = routing['data_residency']
    manifest['security_states']['LOCAL_ONLY'] = routing['data_residency'] == 'LOCAL_ONLY'
    manifest['badges'] = [b for b in manifest['badges'] if b['label'] != 'LOCAL_ONLY']
    manifest['badges'].append({'label': routing['data_residency'], 'tone': 'local' if manifest['security_states']['LOCAL_ONLY'] else 'ghosted'})
    manifest['metadata'] = sanitized_metadata(manifest.get('metadata'))
    # Source evidence uses public policy references only; omit text excerpts.
    manifest['rag_sources'] = [{k: s[k] for k in ('title', 'uri') if k in s} for s in manifest.get('rag_sources', [])]
    payload = json.dumps(manifest, indent=2).encode('utf-8')
    with _lock:
        atomic_write(AUDIT_DIR / f"{manifest['request_id']}.json", payload)
        atomic_write(LATEST_MANIFEST, payload)


def default_manifest():
    return {'request_id': None, 'data_residency': 'NO_ACTIVITY', 'risk_score': None,
            'badges': [], 'security_states': {}, 'summary': 'No requests recorded', 'rag_sources': []}


def read_latest_manifest():
    if not LATEST_MANIFEST.exists():
        return default_manifest()
    try:
        return public_manifest(json.loads(LATEST_MANIFEST.read_text(encoding='utf-8')))
    except (OSError, ValueError):
        return default_manifest()


def audit_count():
    return sum(p.name != LATEST_MANIFEST.name for p in AUDIT_DIR.glob('*.json'))


def vault_file_count():
    return sum(p.is_file() for p in LOCAL_VAULT_DIR.iterdir())


def routing_counts():
    counts = {'local': 0, 'external': 0, 'unknown': 0}
    for path in AUDIT_DIR.glob('*.json'):
        if path == LATEST_MANIFEST:
            continue
        try:
            residency = public_manifest(json.loads(path.read_text()))['data_residency']
            counts[{'LOCAL_ONLY': 'local', 'EXTERNAL_TRANSFER': 'external'}.get(residency, 'unknown')] += 1
        except (ValueError, OSError, KeyError):
            counts['unknown'] += 1
    return counts
