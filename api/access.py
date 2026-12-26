"""ASGI boundary: authenticate before parsing bodies; bound streamed request bytes."""
import hmac
import os
from starlette.responses import JSONResponse


class BodyTooLarge(Exception):
    pass


class AccessBoundary:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        path = scope['path']
        private = path.startswith(('/api', '/ghosted_outputs', '/local_vault', '/audit_manifests', '/docs', '/redoc', '/openapi.json'))
        if not private:
            return await self.app(scope, receive, send)
        headers = dict(scope['headers'])
        token = os.getenv('LAUNCHPAD_API_TOKEN', '')
        supplied = headers.get(b'authorization', b'').decode('latin1')
        if not token:
            return await JSONResponse({'detail': 'API authentication is not configured'}, 503)(scope, receive, send)
        if not hmac.compare_digest(supplied.encode(), ('Bearer '+token).encode()):
            return await JSONResponse({'detail': 'Authentication required'}, 401,
                                      headers={'WWW-Authenticate': 'Bearer'})(scope, receive, send)
        limit = int(os.getenv('LAUNCHPAD_MAX_UPLOAD_BYTES', '10485760')) + 65536 if path == '/api/vision/ghost' else 65536
        try:
            if int(headers.get(b'content-length', b'0')) > limit:
                return await JSONResponse({'detail': 'Request body too large'}, 413)(scope, receive, send)
        except ValueError:
            return await JSONResponse({'detail': 'Invalid content length'}, 400)(scope, receive, send)
        count = 0
        async def bounded_receive():
            nonlocal count
            message = await receive()
            count += len(message.get('body', b''))
            if count > limit:
                raise BodyTooLarge()
            return message
        async def private_send(message):
            if message['type'] == 'http.response.start':
                message['headers'] = list(message.get('headers', [])) + [(b'cache-control', b'no-store'), (b'x-content-type-options', b'nosniff')]
            await send(message)
        # Buffer bounded bodies before parsers so multipart cannot swallow limit errors.
        chunks = []
        try:
            while True:
                message = await bounded_receive()
                chunks.append(message)
                if message['type'] == 'http.disconnect' or not message.get('more_body', False):
                    break
        except BodyTooLarge:
            return await JSONResponse({'detail': 'Request body too large'}, 413)(scope, receive, send)
        async def replay():
            if chunks:
                return chunks.pop(0)
            return await receive()
        await self.app(scope, replay, private_send)
