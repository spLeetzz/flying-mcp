'''Embedded OAuth 2.1 authorization server for the HTTP transport.

Hosted MCP connectors (Claude.ai, ChatGPT, …) often cannot send a static
bearer header: they expect the standard discovery dance — `401` with a
`resource_metadata` pointer, a protected-resource document naming an
authorization server, AS metadata, then tokens. This module implements
that surface so Flying MCP works behind such connectors:

- `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`
- Dynamic client registration (`POST /oauth/register`, RFC 7591)
- Authorization code + PKCE (S256) with a consent page. Approving requires
  typing the server's existing bearer token (the approval password), so a
  stolen authorize URL alone cannot mint tokens.
- Client credentials for a static client-id/secret pair (the “paste a
  client secret into the connector” flow), refresh-token rotation, revocation.
- Access tokens are opaque and hashed at rest (in the persisted store, so
  connector tokens survive server restarts until they expire); the static
  bearer token keeps working alongside them (local scripts).

Clients (hashed secrets) and issued access/refresh tokens (hashed) persist
in a 0600 JSON store under the state dir; authorization codes are in-memory
and short-lived. Standard library only.
'''
from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import secrets
import sys
import threading
import time
import urllib.parse
from pathlib import Path

ACCESS_TTL = 3600
CODE_TTL = 600
REFRESH_TTL = 30 * 86400


class OAuthError(Exception):
    def __init__(self, error, description='', status=400):
        super().__init__(description or error)
        self.error = error
        self.description = description or error
        self.status = status

    def body(self):
        return {'error': self.error, 'error_description': self.description}


def _hash(s):
    return hashlib.sha256(s.encode('utf-8')).hexdigest()


def _pkce_challenge(verifier):
    digest = hashlib.sha256(verifier.encode('utf-8')).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')


def _b64url_nopad_decode(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


class OAuthProvider:
    def __init__(self, store_path, static_client_id='flying-mcp', static_secret='',
                 scopes=('mcp:tools',), approval_secret=''):
        self.store_path = Path(store_path)
        self.scopes = list(scopes) or ['mcp:tools']
        self.approval_secret = approval_secret or ''
        self.lock = threading.Lock()
        self.clients = {}
        self.codes = {}
        self.access = {}
        self.refresh = {}
        self._load()
        self._prune()
        self.static_client_id, self.static_secret_generated = self._ensure_static(
            static_client_id, static_secret)
        if not self.approval_secret:
            print('[flying-mcp] oauth: no approval secret configured (set --auth-token); '
                  'the consent page will approve without a password', file=sys.stderr)

    # ---- persistence ---------------------------------------------------------
    def _load(self):
        try:
            data = json.loads(self.store_path.read_text(encoding='utf-8'))
            self.clients = data.get('clients') or {}
            self.access = data.get('access') or {}
            self.refresh = data.get('refresh') or {}
        except (OSError, ValueError):
            self.clients = {}
            self.access = {}
            self.refresh = {}

    def _save(self):
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.store_path.with_suffix('.json.tmp')
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump({'clients': self.clients, 'access': self.access,
                       'refresh': self.refresh}, f)
        os.replace(tmp, self.store_path)
        try:
            os.chmod(self.store_path, 0o600)
        except OSError:
            pass

    def _ensure_static(self, client_id, secret):
        rec = self.clients.get(client_id)
        generated = None
        plain = secret or None
        if rec is None:
            if not plain:
                plain = secrets.token_urlsafe(32)
                generated = plain
            rec = {'client_id': client_id, 'secret_hash': _hash(plain), 'name': client_id,
                   'redirect_uris': [], 'allow_any_redirect': True,
                   'scope': ' '.join(self.scopes), 'auth_method': 'client_secret_basic',
                   'grant_types': ['authorization_code', 'refresh_token', 'client_credentials'],
                   'response_types': ['code'], 'static': True, 'created': int(time.time())}
            self.clients[client_id] = rec
            self._save()
        elif plain and not secrets.compare_digest(_hash(plain), rec.get('secret_hash') or ''):
            rec['secret_hash'] = _hash(plain)
            self._save()
        return client_id, generated

    # ---- discovery documents ---------------------------------------------------
    def protected_resource(self, base):
        return {'resource': base + '/mcp',
                'authorization_servers': [base],
                'scopes_supported': self.scopes,
                'bearer_methods_supported': ['header']}

    def authorization_server(self, base):
        return {'issuer': base,
                'authorization_endpoint': base + '/oauth/authorize',
                'token_endpoint': base + '/oauth/token',
                'registration_endpoint': base + '/oauth/register',
                'revocation_endpoint': base + '/oauth/revoke',
                'response_types_supported': ['code'],
                'grant_types_supported': ['authorization_code', 'refresh_token',
                                          'client_credentials'],
                'code_challenge_methods_supported': ['S256'],
                'token_endpoint_auth_methods_supported': ['client_secret_basic',
                                                          'client_secret_post', 'none'],
                'scopes_supported': self.scopes,
                'token_endpoint_auth_signing_alg_values_supported': ['HS256']}

    # ---- dynamic client registration ---------------------------------------------
    def register(self, params):
        if not isinstance(params, dict):
            raise OAuthError('invalid_client_metadata', 'request body must be a JSON object')
        redirect_uris = params.get('redirect_uris') or []
        if not isinstance(redirect_uris, list) or not all(isinstance(u, str) for u in redirect_uris):
            raise OAuthError('invalid_redirect_uri', 'redirect_uris must be an array of strings')
        grant_types = params.get('grant_types') or ['authorization_code', 'refresh_token']
        response_types = params.get('response_types') or ['code']
        auth_method = params.get('token_endpoint_auth_method') or 'client_secret_basic'
        if 'authorization_code' in grant_types and not redirect_uris:
            raise OAuthError('invalid_redirect_uri',
                             'redirect_uris is required for authorization_code clients')
        client_id = 'flying-' + secrets.token_urlsafe(12)
        public = auth_method == 'none'
        secret_plain = None if public else secrets.token_urlsafe(32)
        scope = params.get('scope') or ' '.join(self.scopes)
        rec = {'client_id': client_id,
               'secret_hash': None if public else _hash(secret_plain),
               'name': params.get('client_name') or client_id,
               'redirect_uris': redirect_uris, 'allow_any_redirect': False,
               'scope': scope, 'auth_method': auth_method,
               'grant_types': grant_types, 'response_types': response_types,
               'created': int(time.time())}
        with self.lock:
            self.clients[client_id] = rec
            self._save()
        out = {'client_id': client_id, 'client_name': rec['name'],
               'redirect_uris': redirect_uris, 'scope': scope,
               'token_endpoint_auth_method': auth_method,
               'grant_types': grant_types, 'response_types': response_types,
               'issued_at': rec['created']}
        if secret_plain:
            out['client_secret'] = secret_plain
        return out

    # ---- client authentication -----------------------------------------------------
    def authenticate(self, form, authorization_header):
        cid = secret = None
        if authorization_header and authorization_header[:6].lower() == 'basic ':
            try:
                decoded = base64.b64decode(authorization_header[6:]).decode('utf-8')
                u, _, p = decoded.partition(':')
                cid = urllib.parse.unquote_plus(u)
                secret = urllib.parse.unquote_plus(p)
            except Exception:  # noqa: BLE001
                raise OAuthError('invalid_client', 'malformed Basic credentials', 401)
        cid = cid or form.get('client_id') or None
        secret = secret if secret is not None else form.get('client_secret')
        if not cid:
            raise OAuthError('invalid_client', 'client_id is required', 401)
        rec = self.clients.get(cid)
        if rec is None:
            raise OAuthError('invalid_client', 'unknown client_id', 401)
        if rec.get('auth_method') == 'none':
            return rec
        if not secret or not rec.get('secret_hash') or \
                not secrets.compare_digest(_hash(secret), rec['secret_hash']):
            raise OAuthError('invalid_client', 'client authentication failed', 401)
        return rec

    # ---- authorization endpoint ------------------------------------------------------
    def _check_scope(self, requested):
        scopes = (requested or '').split() or list(self.scopes)
        bad = [s for s in scopes if s not in self.scopes]
        if bad:
            raise OAuthError('invalid_scope', f'unsupported scope(s): {" ".join(bad)}')
        return ' '.join(scopes)

    def begin_authorize(self, q):
        if q.get('response_type') != 'code':
            raise OAuthError('unsupported_response_type', 'only response_type=code is supported')
        rec = self.clients.get(q.get('client_id') or '')
        if rec is None:
            raise OAuthError('invalid_request', 'unknown client_id')
        redirect_uri = q.get('redirect_uri') or ''
        registered = rec.get('redirect_uris') or []
        if not redirect_uri:
            if len(registered) == 1:
                redirect_uri = registered[0]
            else:
                raise OAuthError('invalid_request', 'redirect_uri is required')
        if registered and redirect_uri not in registered:
            raise OAuthError('invalid_request', 'redirect_uri is not registered for this client')
        if not registered and not rec.get('allow_any_redirect'):
            raise OAuthError('invalid_request', 'redirect_uri is required')
        if rec.get('allow_any_redirect') and redirect_uri not in registered:
            parsed = urllib.parse.urlparse(redirect_uri)
            if parsed.scheme not in ('https', 'http'):
                raise OAuthError('invalid_request', 'redirect_uri must be http(s)')
        method = q.get('code_challenge_method') or ''
        if q.get('code_challenge') and method not in ('S256',):
            raise OAuthError('invalid_request', 'only S256 PKCE is supported')
        if rec.get('auth_method') == 'none' and not q.get('code_challenge'):
            raise OAuthError('invalid_request', 'public clients must send a PKCE code_challenge')
        scope = self._check_scope(q.get('scope'))
        return {'client_id': rec['client_id'], 'client_name': rec.get('name') or rec['client_id'],
                'redirect_uri': redirect_uri, 'scope': scope, 'state': q.get('state') or '',
                'code_challenge': q.get('code_challenge') or '',
                'code_challenge_method': method or '',
                'resource': q.get('resource') or ''}

    def consent_page(self, p):
        scope = html.escape(p['scope'])
        client = html.escape(p['client_name'])
        hidden = ''.join(f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(str(v))}">'
                         for k, v in p.items())
        password = ('<label>Server approval password '
                    '<input type="password" name="approval_password" autocomplete="current-password" '
                    'required></label>' if self.approval_secret else
                    '<p>No approval password is configured on this server.</p>')
        return ('<!doctype html><html><head><meta charset="utf-8">'
                '<title>Approve Flying MCP access</title></head><body>'
                '<h1>Approve access</h1>'
                f'<p><strong>{client}</strong> is requesting access to this Flying MCP server '
                f'with scope <code>{scope}</code>.</p>'
                '<form method="POST" action="/oauth/authorize">' + hidden + password + '<br>'
                '<button name="action" value="approve">Approve</button> '
                '<button name="action" value="deny">Deny</button>'
                '</form></body></html>')

    def complete_authorize(self, form):
        p = {'client_id': form.get('client_id', ''), 'client_name': form.get('client_name', ''),
             'redirect_uri': form.get('redirect_uri', ''), 'scope': form.get('scope', ''),
             'state': form.get('state', ''), 'code_challenge': form.get('code_challenge', ''),
             'code_challenge_method': form.get('code_challenge_method', ''),
             'resource': form.get('resource', '')}
        # Re-validate against the registry (form fields are client-controlled).
        checked = self.begin_authorize({**p, 'response_type': 'code'})
        sep = '&' if '?' in checked['redirect_uri'] else '?'
        state_q = f'&state={urllib.parse.quote(checked["state"])}' if checked['state'] else ''
        if form.get('action') == 'deny':
            return f'{checked["redirect_uri"]}{sep}error=access_denied{state_q}'
        password = form.get('approval_password') or form.get('password') or ''
        if self.approval_secret and not secrets.compare_digest(password, self.approval_secret):
            raise OAuthError('access_denied', 'invalid approval password', 403)
        code = secrets.token_urlsafe(32)
        with self.lock:
            self._prune()
            self.codes[_hash(code)] = {**checked, 'exp': time.time() + CODE_TTL}
        return f'{checked["redirect_uri"]}{sep}code={urllib.parse.quote(code)}{state_q}'

    # ---- token endpoint ---------------------------------------------------------------
    def _prune(self):
        now = time.time()
        self.codes = {k: v for k, v in self.codes.items() if v['exp'] > now}
        self.access = {k: v for k, v in self.access.items() if v['exp'] > now}
        self.refresh = {k: v for k, v in self.refresh.items() if v['exp'] > now}

    def _issue(self, client_id, scope, with_refresh=True):
        access = secrets.token_urlsafe(32)
        out = {'access_token': access, 'token_type': 'Bearer',
               'expires_in': ACCESS_TTL, 'scope': scope}
        with self.lock:
            self._prune()
            self.access[_hash(access)] = {'client_id': client_id, 'scope': scope,
                                          'exp': time.time() + ACCESS_TTL}
            if with_refresh:
                refresh = secrets.token_urlsafe(32)
                self.refresh[_hash(refresh)] = {'client_id': client_id, 'scope': scope,
                                                'exp': time.time() + REFRESH_TTL}
                out['refresh_token'] = refresh
            self._save()
        return out

    def token_request(self, form, authorization_header):
        grant = form.get('grant_type') or ''
        client = self.authenticate(form, authorization_header)
        if grant == 'client_credentials':
            if 'client_credentials' not in (client.get('grant_types') or []) and \
                    not client.get('static'):
                raise OAuthError('unauthorized_client', 'grant not allowed for this client')
            scope = self._check_scope(form.get('scope') or client.get('scope'))
            return self._issue(client['client_id'], scope, with_refresh=False)
        if grant == 'authorization_code':
            code = form.get('code') or ''
            with self.lock:
                rec = self.codes.pop(_hash(code), None)
                self._prune()
            if rec is None:
                raise OAuthError('invalid_grant', 'code is invalid, expired, or already used')
            if rec['client_id'] != client['client_id']:
                raise OAuthError('invalid_grant', 'code was issued to a different client')
            if form.get('redirect_uri') and form['redirect_uri'] != rec['redirect_uri']:
                raise OAuthError('invalid_grant', 'redirect_uri does not match the authorization request')
            if rec.get('code_challenge'):
                verifier = form.get('code_verifier') or ''
                if not verifier or not secrets.compare_digest(
                        _pkce_challenge(verifier), rec['code_challenge']):
                    raise OAuthError('invalid_grant', 'PKCE verification failed')
            return self._issue(client['client_id'], rec['scope'])
        if grant == 'refresh_token':
            raw = form.get('refresh_token') or ''
            with self.lock:
                rec = self.refresh.pop(_hash(raw), None)  # rotation: old refresh dies either way
                self._prune()
            if rec is None or rec['client_id'] != client['client_id']:
                raise OAuthError('invalid_grant', 'refresh token is invalid, expired, or already used')
            scope = self._check_scope(form.get('scope') or rec['scope'])
            return self._issue(client['client_id'], scope)
        raise OAuthError('unsupported_grant_type', f'unsupported grant_type {grant!r}')

    def revoke(self, form, authorization_header):
        try:
            client = self.authenticate(form, authorization_header)
        except OAuthError:
            return  # RFC 7009: unknown/invalid tokens still get 200
        raw = form.get('token') or ''
        if not raw:
            return
        with self.lock:
            for store in (self.access, self.refresh):
                rec = store.get(_hash(raw))
                if rec and rec['client_id'] == client['client_id']:
                    store.pop(_hash(raw), None)
            self._save()

    # ---- resource-side validation -------------------------------------------------------
    def validate_access(self, token):
        if not token:
            return None
        with self.lock:
            self._prune()
            rec = self.access.get(_hash(token))
            return dict(rec) if rec else None
