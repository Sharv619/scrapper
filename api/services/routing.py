"""Request-scoped transfer evidence. An attempted send is conservatively a transfer."""
from contextvars import ContextVar
from urllib.parse import urlsplit
import os

_events = ContextVar('transfers', default=None)


def begin_routing():
    _events.set([])


def external_enabled():
    return os.getenv('LAUNCHPAD_ALLOW_EXTERNAL', '0') == '1'


def ollama_base():
    # Local means loopback only. Do not allow redirects, URL credentials or proxies.
    value = os.getenv('OLLAMA_BASE_URL', 'http://127.0.0.1:11434').rstrip('/')
    parts = urlsplit(value)
    if (parts.scheme != 'http' or parts.hostname not in {'localhost', '127.0.0.1', '::1'}
            or parts.username or parts.password or parts.path or parts.query or parts.fragment):
        raise ValueError('Ollama must use a loopback HTTP origin')
    return value


def record_transfer(provider, destination, payload_bytes, *, external, outcome='attempted'):
    events = _events.get()
    if events is None:
        begin_routing()
        events = _events.get()
    event = {'provider': provider, 'destination': destination, 'payload_bytes': payload_bytes,
             'external': external, 'outcome': outcome}
    events.append(event)
    return event


def routing_snapshot(provider='local-heuristics'):
    events = list(_events.get() or [])
    external = any(e['external'] and e['outcome'] != 'not_sent' for e in events)
    return {'provider': provider, 'data_residency': 'EXTERNAL_TRANSFER' if external else 'LOCAL_ONLY',
            'transfers': events, 'external_opt_in': external_enabled()}
