#!/usr/bin/env python3
"""
Standalone OIDC Provider Server

Run this server before starting the gateway when testing with OIDC.
The gateway can then validate tokens against this server.
"""

import base64
import hashlib
import json
import re
import uuid
import jwt
import os
import sys
import secrets
import logging
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
import urllib.request
import urllib.error
from urllib.parse import urlparse, parse_qs, quote, unquote, urlencode
from jinja2 import Environment, FileSystemLoader, select_autoescape

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)

PORT = 8888
SERVICE_VERSION = os.getenv('MOCK_OIDC_VERSION', 'dev')
JWT_SECRET = os.getenv('SECRET', "test-jwt-secret-key-do-not-use-in-production")
ISSUER = os.getenv('ISSUER', f"http://localhost:{PORT}")
CLIENT_ID = os.getenv('CLIENT_ID', "test-client")
CLIENT_SECRET = os.getenv('CLIENT_SECRET', "test-secret")
ROLES_CLAIM = os.getenv('ROLES_CLAIM', 'groups').lower()
STRICT_CLIENT_AUTH = os.getenv('STRICT_CLIENT_AUTH', 'true').lower() in ('1','true','yes')
# Optional fixed audience for access tokens (e.g. MCP resource URL). Empty → aud = client_id.
ACCESS_TOKEN_AUDIENCE = os.getenv('ACCESS_TOKEN_AUDIENCE', '').strip()
# RFC 7591 Dynamic Client Registration
DCR_ENABLED = os.getenv('DCR_ENABLED', 'true').lower() in ('1', 'true', 'yes')
# Comma-separated redirect URI allowlist for DCR. Empty → Cursor defaults + demo /callback.
_DCR_REDIRECT_ENV = os.getenv('DCR_ALLOWED_REDIRECT_URIS', '').strip()
# If true, accept any redirect_uri in registration (still useful for local mocks).
DCR_ALLOW_ANY_REDIRECT = os.getenv('DCR_ALLOW_ANY_REDIRECT', 'false').lower() in ('1', 'true', 'yes')
# Cursor MCP OAuth callback URIs (minimum useful DCR surface).
_CURSOR_REDIRECT_URIS = (
    'http://localhost:8787/callback',
    'https://www.cursor.com/agents/mcp/oauth/callback',
)
# Per-scope default claims for login forms: DEFAULT_CLAIMS_<SCOPE> env vars (JSON).
# Placeholders: "$uuid" → fresh UUID; "$email" → givenname-surname@domain;
# "$given_name" / "$family_name" / "$name" → matching name parts for the same person.
_BUILTIN_SCOPE_DEFAULT_CLAIMS = {
    'openid': {'sub': '$uuid'},
    # RFC 6749/OIDC: offline_access indicates consent for refresh tokens.
    # It is intentionally claimless, but must still be advertised in discovery.
    'offline_access': {},
    'profile': {'name': '$name', 'given_name': '$given_name', 'family_name': '$family_name', 'preferred_username': '$email'},
    'email': {'email': '$email', 'email_verified': True},
}
_BUILTIN_SCOPE_DEFAULT_CLAIMS[ROLES_CLAIM] = {ROLES_CLAIM: ['developer']}
DEFAULT_EMAIL_DOMAIN = os.getenv('DEFAULT_EMAIL_DOMAIN', 'example.com').strip() or 'example.com'
_GIVEN_NAMES = (
    'alice', 'bob', 'carol', 'dave', 'erin', 'frank', 'grace', 'henry', 'ivy', 'jack',
    'kate', 'leo', 'mia', 'noah', 'olivia', 'paul', 'quinn', 'rosa', 'sam', 'tina',
)
_FAMILY_NAMES = (
    'anderson', 'baker', 'clark', 'davis', 'evans', 'foster', 'garcia', 'harris',
    'ivanov', 'jones', 'klein', 'lopez', 'martin', 'nguyen', 'owen', 'patel',
    'quinn', 'reed', 'smith', 'taylor',
)
# Optional base path (when the app is mounted at a subpath behind a reverse proxy)
BASE_PATH = os.getenv('BASE_PATH', '')
if BASE_PATH:
    # normalize: ensure leading slash, no trailing slash (unless root)
    if not BASE_PATH.startswith('/'):
        BASE_PATH = '/' + BASE_PATH
    if BASE_PATH.endswith('/') and BASE_PATH != '/':
        BASE_PATH = BASE_PATH.rstrip('/')


def _looks_like_hostname_only_segment(s: str) -> bool:
    """
    True if s looks like a DNS hostname (not a URL path segment like v1.0).
    Used to detect BASE_PATH mis-set to the host name instead of a mount path.
    """
    s = (s or '').strip().strip('/')
    if not s or '/' in s:
        return False
    # Require a TLD of 2+ letters so "v1.0" is not treated as a hostname
    return bool(re.match(
        r'^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9-]+)*\.[a-zA-Z]{2,}$',
        s,
    ))


def _effective_base_path() -> str:
    """BASE_PATH for URL building; empty if unset or mis-set (hostname instead of path)."""
    if not BASE_PATH:
        return ''
    inner = BASE_PATH.strip('/')
    if _looks_like_hostname_only_segment(inner):
        logger.warning(
            "BASE_PATH=%r looks like a hostname, not a mount path (e.g. /oidc). "
            "Ignoring BASE_PATH for URLs. Set ISSUER to the full public URL and "
            "BASE_PATH only when the app is under a subpath.",
            BASE_PATH,
        )
        return ''
    return BASE_PATH


def public_url(path: str) -> str:
    """Absolute URL for this service (issuer + optional base path + path)."""
    p = path if path.startswith('/') else '/' + path
    base = _effective_base_path()
    issuer_norm = ISSUER.rstrip('/')
    parsed = urlparse(issuer_norm)
    issuer_path = (parsed.path or '').rstrip('/')
    # If ISSUER already includes the mount path, do not append BASE_PATH again
    if base:
        b = base.rstrip('/')
        if issuer_path.endswith(b) or issuer_path == b:
            base = ''
    return issuer_norm + base + p


def oauth_callback_uri() -> str:
    """OAuth redirect_uri for the demo /callback page (must match authorize exactly)."""
    return public_url('/callback')


def dcr_allowed_redirect_uris() -> list[str]:
    """Redirect URIs accepted by Dynamic Client Registration."""
    if _DCR_REDIRECT_ENV:
        return [u.strip() for u in _DCR_REDIRECT_ENV.split(',') if u.strip()]
    uris = list(_CURSOR_REDIRECT_URIS)
    demo = oauth_callback_uri()
    if demo not in uris:
        uris.append(demo)
    return uris


def resolve_access_token_audience(client_id: str) -> str:
    """aud claim: ACCESS_TOKEN_AUDIENCE when set, otherwise the initiating client_id."""
    return ACCESS_TOKEN_AUDIENCE or client_id or CLIENT_ID


def _normalize_scope_string(scope: str | None) -> str:
    """Return a normalized space-separated scope string (empty if none)."""
    return ' '.join(_parse_scopes(scope or ''))


def should_issue_refresh_token(scope: str | None) -> bool:
    """
    Issue refresh tokens when offline_access is granted.
    When no scope was requested (legacy/demo flows), keep issuing refresh for compatibility.
    """
    scopes = _parse_scopes(scope or '')
    if not scopes:
        return True
    return 'offline_access' in scopes


# RFC 8628 device flow: poll interval (seconds); set to 0 in tests to skip slow_down
DEVICE_POLL_INTERVAL = int(os.getenv('DEVICE_POLL_INTERVAL', '5'))
DEVICE_EXPIRES_SEC = int(os.getenv('DEVICE_EXPIRES_SEC', '600'))
ACCESS_TOKEN_TTL_SEC = int(os.getenv('ACCESS_TOKEN_TTL_SEC', '3600'))
REFRESH_TOKEN_TTL_SEC = int(os.getenv('REFRESH_TOKEN_TTL_SEC', str(7 * 24 * 3600)))
# pam-weblogin: how long a session stays open waiting for browser login
PAM_SESSION_EXPIRES_SEC = int(os.getenv('PAM_SESSION_EXPIRES_SEC', '120'))
# pam-weblogin: Bearer token required on start/check-pin (defaults to CLIENT_SECRET)
PAM_TOKEN = os.getenv('PAM_TOKEN', '')
# pam-weblogin: upstream proxy — when set, start/check-pin are forwarded 1:1 to upstream
PAM_UPSTREAM_URL = os.getenv('PAM_UPSTREAM_URL', '').rstrip('/')
PAM_UPSTREAM_TOKEN = os.getenv('PAM_UPSTREAM_TOKEN', '')


def _normalize_user_code(code: str) -> str:
    """Normalize user code for lookup (case-insensitive, ignore hyphen/spaces)."""
    return re.sub(r'[\s-]+', '', (code or '').upper())


def _generate_user_code() -> str:
    """Human-readable user code (RFC 8628-style unambiguous charset)."""
    alphabet = 'BCDFGHJKLMNPQRSTVWXZ2356789'
    a = ''.join(secrets.choice(alphabet) for _ in range(4))
    b = ''.join(secrets.choice(alphabet) for _ in range(4))
    return f'{a}-{b}'


def _verify_pkce(stored_challenge: str, stored_method: str, code_verifier: str) -> bool:
    """RFC 7636: check code_verifier against stored code_challenge for S256 or plain."""
    if not stored_challenge or not code_verifier:
        return False
    m = (stored_method or "S256").upper()
    if m == "S256":
        expected = base64.urlsafe_b64encode(
            hashlib.sha256(code_verifier.encode()).digest()
        ).decode().rstrip("=")
        return expected == stored_challenge
    if m == "PLAIN":
        return code_verifier == stored_challenge
    return False


def _normalize_claim_keys(claims: dict) -> dict:
    """Return claims with all keys lowercased."""
    if not isinstance(claims, dict):
        return {}
    return {str(k).lower(): v for k, v in claims.items()}


def _parse_scopes(scope: str) -> list[str]:
    """Split an OAuth scope string into individual scope names."""
    return [s for s in (scope or '').split() if s]


# Authorize query params that are opaque (often base64) and must not treat '+' as space.
_OPAQUE_AUTHORIZE_PARAMS = frozenset({
    'state', 'nonce', 'code_challenge', 'code_verifier',
})


def _query_param_opaque(query: str, name: str) -> str:
    """Return one query value with percent-decoding only (literal '+' preserved)."""
    for part in (query or '').split('&'):
        if not part:
            continue
        key, _, val = part.partition('=')
        if unquote(key) == name:
            return unquote(val)
    return ''


def parse_authorize_query(query: str) -> dict:
    """
    Parse /authorize query params.

    Normal form-decoding for scope/client_id/etc. (so 'openid+email' → 'openid email'),
    but opaque params (state, nonce, code_challenge) keep literal '+'.
    """
    params = parse_qs(query or '', keep_blank_values=True)
    present = {
        unquote(part.partition('=')[0])
        for part in (query or '').split('&') if part
    }
    for name in _OPAQUE_AUTHORIZE_PARAMS:
        if name in present:
            params[name] = [_query_param_opaque(query, name)]
    return params


def build_authorization_redirect(redirect_uri: str, *, code: str, state: str = '') -> str:
    """Build the post-login redirect Location with properly encoded code/state."""
    params = [('code', code)]
    if state:
        params.append(('state', state))
    # Preserve any existing query on redirect_uri (unusual but legal).
    sep = '&' if urlparse(redirect_uri).query else '?'
    return f"{redirect_uri}{sep}{urlencode(params)}"


def _scope_env_var(scope: str) -> str:
    """Map a scope name to its DEFAULT_CLAIMS_<SCOPE> environment variable."""
    suffix = re.sub(r'[^A-Z0-9]', '_', scope.upper())
    return f'DEFAULT_CLAIMS_{suffix}'


def _claims_for_scope(scope: str) -> dict:
    """Return default claims template for one scope (without $uuid expansion)."""
    scope_key = scope.strip().lower()
    if not scope_key:
        return {}
    env_key = _scope_env_var(scope_key)
    raw = os.getenv(env_key, '').strip()
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return _normalize_claim_keys(parsed)
            logger.warning("%s must be a JSON object; using built-in for scope %r", env_key, scope_key)
        except json.JSONDecodeError as exc:
            logger.warning("Invalid %s JSON (%s); using built-in for scope %r", env_key, exc, scope_key)
    return _normalize_claim_keys(_BUILTIN_SCOPE_DEFAULT_CLAIMS.get(scope_key, {}))


def _configured_default_claims(scopes: str | list[str] | None = None) -> dict:
    """Merge default claim templates for the requested scope(s)."""
    if scopes is None:
        scope_list = ['openid']
    elif isinstance(scopes, str):
        scope_list = _parse_scopes(scopes)
    else:
        scope_list = [s for s in scopes if s]
    if not scope_list:
        scope_list = ['openid']
    merged = {}
    for scope in scope_list:
        merged.update(_claims_for_scope(scope))
    return merged


def _iter_default_claims_config():
    """Yield (scope, env_key, claims, source) for startup logging."""
    seen_env_keys = set()
    for scope_name in sorted(_BUILTIN_SCOPE_DEFAULT_CLAIMS):
        env_key = _scope_env_var(scope_name)
        seen_env_keys.add(env_key)
        configured = os.getenv(env_key, '').strip()
        source = env_key if configured else 'built-in'
        yield scope_name, env_key, _claims_for_scope(scope_name), source
    for env_key in sorted(os.environ):
        if not env_key.startswith('DEFAULT_CLAIMS_') or env_key in seen_env_keys:
            continue
        scope_label = env_key[len('DEFAULT_CLAIMS_'):].lower()
        yield scope_label, env_key, _claims_for_scope(scope_label), 'env'


def supported_scopes() -> list[str]:
    """OAuth scopes derived from configured DEFAULT_CLAIMS_<SCOPE> entries."""
    scopes = []
    seen = set()
    for scope_name, _env_key, _claims, _source in _iter_default_claims_config():
        if scope_name in seen:
            continue
        seen.add(scope_name)
        scopes.append(scope_name)
    if 'openid' in scopes:
        scopes.remove('openid')
        scopes.insert(0, 'openid')
    return scopes or ['openid']


def supported_claims() -> list[str]:
    """Claim names derived from configured default claims across all scopes."""
    claims = set()
    for _scope, _env_key, scope_claims, _source in _iter_default_claims_config():
        for key in scope_claims:
            key_l = str(key).lower()
            if not key_l.startswith('('):
                claims.add(key_l)
    return sorted(claims)


def _random_person() -> dict:
    """Pick a random given/family name pair used by $email / $name placeholders."""
    given = secrets.choice(_GIVEN_NAMES)
    family = secrets.choice(_FAMILY_NAMES)
    local = f'{given}-{family}'
    return {
        'given_name': given.capitalize(),
        'family_name': family.capitalize(),
        'name': f'{given.capitalize()} {family.capitalize()}',
        'email': f'{local}@{DEFAULT_EMAIL_DOMAIN}',
        'preferred_username': local,
    }


def _expand_placeholder_value(value, person: dict):
    """Expand placeholder tokens in a string using a shared person + fresh UUIDs."""
    if not isinstance(value, str) or '$' not in value:
        return value
    # Replace longer names first so $given_name wins over a hypothetical $given
    replacements = (
        ('$preferred_username', person['preferred_username']),
        ('$given_name', person['given_name']),
        ('$family_name', person['family_name']),
        ('$email', person['email']),
        ('$name', person['name']),
        ('$uuid', str(uuid.uuid4())),
    )
    out = value
    for token, replacement in replacements:
        if token in out:
            # Fresh UUID per occurrence when the whole value or a fragment uses $uuid
            if token == '$uuid':
                while token in out:
                    out = out.replace(token, str(uuid.uuid4()), 1)
            else:
                out = out.replace(token, replacement)
    return out


def _expand_claim_placeholders(claims: dict, person: dict | None = None) -> dict:
    """Return a copy of claims with placeholders ($uuid, $email, $name, …) expanded."""
    if person is None:
        person = _random_person()
    out = {}
    for key, value in claims.items():
        if isinstance(value, dict):
            out[key] = _expand_claim_placeholders(value, person)
        elif isinstance(value, list):
            out[key] = [
                _expand_placeholder_value(item, person) if isinstance(item, str) else item
                for item in value
            ]
        elif isinstance(value, str):
            out[key] = _expand_placeholder_value(value, person)
        else:
            out[key] = value
    if 'sub' not in out or not out.get('sub'):
        out['sub'] = str(uuid.uuid4())
    return out


def default_userinfo(scopes: str | list[str] | None = None, overrides: dict | None = None) -> dict:
    """Default claims for login forms; cookie values take precedence when present."""
    info = _expand_claim_placeholders(_configured_default_claims(scopes))
    if overrides:
        info.update(_normalize_claim_keys(overrides))
    return info


def _userinfo_from_cookie(cookie_header: str):
    """Parse mock_oidc_userinfo cookie into a claims dict, or None."""
    if not cookie_header:
        return None
    for part in cookie_header.split(';'):
        kv = part.strip()
        if not kv.startswith('mock_oidc_userinfo='):
            continue
        try:
            cookie_val = unquote(kv.split('=', 1)[1])
            parsed = json.loads(cookie_val)
            if isinstance(parsed, dict):
                return _normalize_claim_keys(parsed)
        except Exception:
            pass
        break
    return None


def resolve_form_userinfo(
    cookie_header: str,
    scopes: str | list[str] | None = None,
    overrides: dict | None = None,
) -> dict:
    """Cookie-backed userinfo for forms, otherwise scope-based configured defaults."""
    saved = _userinfo_from_cookie(cookie_header)
    if saved:
        return saved
    return default_userinfo(scopes, overrides)


def _int_to_base64url(i: int) -> str:
    """Encode a positive integer as base64url (JWK n/e)."""
    byt = i.to_bytes((i.bit_length() + 7) // 8 or 1, 'big')
    return base64.urlsafe_b64encode(byt).decode().rstrip('=')


def _load_rsa_key_and_jwks():
    """Load or generate RSA key pair and build JWKS with x5c. Returns (private_key_pem, public_key, jwks_keys)."""
    private_key = None
    cert_pem = None

    # Optional: load private key from env (path or PEM)
    key_src = os.getenv('OIDC_RSA_PRIVATE_KEY', '').strip()
    if key_src:
        if os.path.isfile(key_src):
            with open(key_src, 'rb') as f:
                key_pem = f.read()
        else:
            key_pem = key_src.encode() if isinstance(key_src, str) else key_src
        private_key = serialization.load_pem_private_key(key_pem, password=None)

    # Optional: load cert for x5c (path or PEM)
    cert_src = os.getenv('OIDC_X509_CERT', '').strip()
    if cert_src:
        if os.path.isfile(cert_src):
            with open(cert_src, 'rb') as f:
                cert_pem = f.read()
        else:
            cert_pem = cert_src.encode() if isinstance(cert_src, str) else cert_src

    if private_key is None:
        # Generate RSA key and self-signed cert for x5c
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "mock-oidc"),
        ])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))
            .sign(private_key, hashes.SHA256())
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)

    public_key = private_key.public_key()
    numbers = public_key.public_numbers()
    kid = "mock-oidc-rs256"

    jwk = {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": _int_to_base64url(numbers.n),
        "e": _int_to_base64url(numbers.e),
    }
    # x5c intentionally omitted — bare RSA key fields only (kty, kid, use, alg, n, e)

    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return private_key_pem, public_key, [jwk]


RSA_PRIVATE_KEY, RSA_PUBLIC_KEY, JWKS_KEYS = _load_rsa_key_and_jwks()
JWT_KEY_ID = JWKS_KEYS[0]["kid"] if JWKS_KEYS else "mock-oidc-rs256"

# Store authorization codes temporarily (in production, use Redis or similar)
AUTH_CODES = {}
# Store access token data (username, roles) for /userinfo endpoint
TOKEN_DATA = {}
# RFC 8628 device authorization: device_code -> grant record
DEVICE_GRANTS = {}
# normalized user_code -> device_code (pending grants only)
USER_CODE_INDEX = {}
# opaque refresh_token -> session (authorization_code / device_code / refresh rotation)
REFRESH_TOKENS = {}
# pam-weblogin sessions: session_id -> session record
PAM_SESSIONS = {}
# RFC 7591 dynamically registered clients: client_id -> registration record
REGISTERED_CLIENTS = {}


def get_client(client_id: str):
    """Return static or dynamically registered client metadata, or None."""
    if not client_id:
        return None
    if client_id == CLIENT_ID:
        return {
            'client_id': CLIENT_ID,
            'client_secret': CLIENT_SECRET,
            'token_endpoint_auth_method': 'client_secret_post',
            'redirect_uris': None,  # static mock client: any redirect_uri accepted
            'grant_types': [
                'authorization_code',
                'refresh_token',
                'client_credentials',
                'urn:ietf:params:oauth:grant-type:device_code',
            ],
            'response_types': ['code'],
            'client_name': 'static',
        }
    return REGISTERED_CLIENTS.get(client_id)


def is_public_client(client: dict | None) -> bool:
    """True when token_endpoint_auth_method is none (public / PKCE client)."""
    if not client:
        return False
    return (client.get('token_endpoint_auth_method') or '') == 'none'


def client_redirect_allowed(client: dict | None, redirect_uri: str) -> bool:
    """Validate redirect_uri against registered client allowlist (static client: any)."""
    if not redirect_uri:
        return False
    if not client:
        return False
    allowed = client.get('redirect_uris')
    if allowed is None:
        return True
    return redirect_uri in allowed


def _authenticate_client(handler, params, *, optional_secret: bool = False) -> tuple[dict | None, str | None]:
    """
    Resolve and authenticate the OAuth client from Basic auth or form params.
    Returns (client, error_code). error_code is set on failure.
    Public clients (auth method none) need only a known client_id.
    optional_secret: when True, confidential clients may omit the secret (mock
    leniency for legacy authorization_code exchanges that only send the code).
    """
    auth_header = handler.headers.get('Authorization', '')
    client_id = None
    client_secret = None

    if auth_header.startswith('Basic '):
        try:
            credentials = base64.b64decode(auth_header[6:]).decode('utf-8')
            client_id, client_secret = credentials.split(':', 1)
        except Exception:
            return None, 'invalid_client'
    else:
        client_id = params.get('client_id', [''])[0]
        client_secret = params.get('client_secret', [''])[0]

    if not client_id:
        return None, 'invalid_client'

    client = get_client(client_id)
    if client is None:
        if not STRICT_CLIENT_AUTH:
            # Permissive mode: synthesize an unknown confidential-style client
            return {
                'client_id': client_id,
                'client_secret': client_secret or '',
                'token_endpoint_auth_method': 'client_secret_post',
                'redirect_uris': None,
            }, None
        return None, 'invalid_client'

    if is_public_client(client):
        return client, None

    if not STRICT_CLIENT_AUTH:
        return client, None

    expected = client.get('client_secret') or ''
    if optional_secret and not client_secret:
        return client, None
    if not client_secret or not secrets.compare_digest(client_secret, expected):
        return None, 'invalid_client'
    return client, None


def _scope_from_device_user_code(user_code: str) -> str:
    """Return the scope from a pending device grant, if the user code is known."""
    norm = _normalize_user_code(user_code)
    device_code = USER_CODE_INDEX.get(norm)
    if device_code and device_code in DEVICE_GRANTS:
        return DEVICE_GRANTS[device_code].get('scope', '') or ''
    return ''


def build_token_response(
    user_email,
    client_id,
    user_roles,
    custom_claims,
    issue_refresh,
    client_ip_log,
    scope: str = '',
    nonce: str = '',
):
    """Issue access/id token (+ optional refresh). Mutates TOKEN_DATA / REFRESH_TOKENS. Returns JSON dict.

    When nonce was supplied on /authorize, it is included as an OIDC ID Token claim
    (this mock uses the same JWT for access_token and id_token).
    """
    now_tok = datetime.now(timezone.utc)
    ttl = timedelta(seconds=ACCESS_TOKEN_TTL_SEC)
    audience = resolve_access_token_audience(client_id)
    scope_str = _normalize_scope_string(scope)
    payload = {
        "iss": ISSUER,
        "sub": user_email,
        "aud": audience,
        "exp": int((now_tok + ttl).timestamp()),
        "iat": int(now_tok.timestamp()),
        "email": user_email,
        ROLES_CLAIM: user_roles,
        "client_id": client_id,
    }
    if scope_str:
        payload["scope"] = scope_str
    payload.update(custom_claims)
    # Authorize-request nonce wins over any form claim of the same name (OIDC ID Token).
    if nonce:
        payload["nonce"] = nonce

    token = jwt.encode(
        payload, RSA_PRIVATE_KEY, algorithm="RS256",
        headers={"kid": JWT_KEY_ID}
    )

    TOKEN_DATA[token] = {
        'username': user_email,
        'email': user_email,
        'roles': user_roles,
        'sub': user_email,
        'scope': scope_str,
        'client_id': client_id,
        'expires': now_tok + ttl
    }
    TOKEN_DATA[token].update(custom_claims)

    logger.info(f"Token generated for {user_email} from {client_ip_log} - token_id: {token[:20]}...")

    response = {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": ACCESS_TOKEN_TTL_SEC,
        "id_token": token,
    }
    if scope_str:
        response["scope"] = scope_str

    if issue_refresh:
        rt = secrets.token_urlsafe(48)
        cc_store = dict(custom_claims) if isinstance(custom_claims, dict) else {}
        REFRESH_TOKENS[rt] = {
            'client_id': client_id,
            'audience': audience,
            'user_email': user_email,
            'user_roles': user_roles,
            'custom_claims': cc_store,
            'scope': scope_str,
            'expires': now_tok + timedelta(seconds=REFRESH_TOKEN_TTL_SEC),
        }
        response["refresh_token"] = rt

    return response


def redeem_authorization_code_for_callback(code: str, redirect_uri: str):
    """
    In-process authorization-code exchange for GET /callback (avoids nested HTTP to /token).
    Returns (token_response_dict, userinfo_dict). Raises ValueError on failure.
    """
    if code not in AUTH_CODES:
        raise ValueError("invalid_grant")
    code_data = AUTH_CODES[code]
    if datetime.now(timezone.utc) > code_data['expires']:
        del AUTH_CODES[code]
        raise ValueError("expired_token")
    if code_data.get('redirect_uri') != redirect_uri:
        raise ValueError("invalid_grant")
    stored_challenge = code_data.get('code_challenge', '')
    if stored_challenge:
        raise ValueError(
            "PKCE was used on authorize; exchange tokens from your client with code_verifier "
            "(the demo /callback page only supports non-PKCE flows)."
        )

    del AUTH_CODES[code]
    custom_claims = code_data.get('custom_claims', {}) or {}
    user_email = code_data.get('username', '')
    if isinstance(custom_claims, dict):
        user_email = custom_claims.get('email') or custom_claims.get('sub') or user_email
    user_roles = code_data.get('roles', [''])
    client_id = code_data.get('client_id', CLIENT_ID)
    scope = code_data.get('scope', '') or ''
    nonce = code_data.get('nonce', '') or ''
    issue_refresh = should_issue_refresh_token(scope)

    response = build_token_response(
        user_email, client_id, user_roles, custom_claims, issue_refresh, 'oauth-callback',
        scope=scope,
        nonce=nonce,
    )
    at = response['access_token']
    payload = jwt.decode(at, RSA_PUBLIC_KEY, algorithms=['RS256'], options={'verify_aud': False})
    userinfo = {
        "sub": payload.get('sub', ''),
        "email": payload.get('email', ''),
        ROLES_CLAIM: payload.get(ROLES_CLAIM, []),
    }
    for key, value in payload.items():
        if key not in ['iss', 'sub', 'aud', 'exp', 'iat', 'email', 'scope', 'client_id', 'nonce', ROLES_CLAIM]:
            userinfo[key] = value
    return response, userinfo


# Jinja2 templates environment
_TEMPLATE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'templates'))
TEMPLATES = Environment(
    loader=FileSystemLoader(_TEMPLATE_DIR),
    autoescape=select_autoescape(['html', 'xml'])
)

class OIDCHandler(BaseHTTPRequestHandler):
    """OIDC provider HTTP handler"""

    def log_message(self, format, *args):
        """Log requests to stdout with INFO level"""
        client_ip = self.client_address[0] if self.client_address else 'unknown'
        logger.info(f"{self.command} {self.path} - {client_ip} - {format % args}")

    def log_error(self, format, *args):
        """Log errors with ERROR level"""
        client_ip = self.client_address[0] if self.client_address else 'unknown'
        logger.error(f"{self.command} {self.path} - {client_ip} - {format % args}")

    def handle(self):
        """Handle request with error catching"""
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            # Client disconnected - this is normal, don't log scary tracebacks
            client_ip = self.client_address[0] if self.client_address else 'unknown'
            logger.debug(f"Client {client_ip} disconnected during request")
        except Exception as e:
            client_ip = self.client_address[0] if self.client_address else 'unknown'
            logger.error(f"Unexpected error handling request from {client_ip}: {e}", exc_info=True)
    
    def do_GET(self):
        """Handle GET requests"""
        parsed_path = urlparse(self.path)
        client_ip = self.client_address[0] if self.client_address else 'unknown'
        logger.info(f"GET {parsed_path.path} from {client_ip}")

        # Support optional BASE_PATH prefix (strip it for routing)
        orig_path = parsed_path.path
        if BASE_PATH and orig_path.startswith(BASE_PATH):
            routed_path = orig_path[len(BASE_PATH):] or '/'
            # build a new parsed_path-like object for routing convenience
            parsed_path = parsed_path._replace(path=routed_path)
        else:
            routed_path = orig_path

        # Serve static files from /static/* (also handle when mounted under BASE_PATH)
        static_prefix = f"{BASE_PATH}/static" if BASE_PATH else '/static'
        if orig_path.startswith(static_prefix):
            try:
                # Static files live in project_root/static
                static_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
                # compute file path using orig_path (so prefix is stripped)
                rel = orig_path[len(static_prefix):]
                if rel.startswith('/'):
                    rel = rel[1:]
                file_path = os.path.join(static_root, 'static', rel)
                if os.path.isfile(file_path):
                    with open(file_path, 'rb') as fh:
                        self.send_response(200)
                        # Minimal content-type guessing
                        if file_path.endswith('.css'):
                            self.send_header('Content-Type', 'text/css')
                        else:
                            self.send_header('Content-Type', 'application/octet-stream')
                        self.end_headers()
                        self.wfile.write(fh.read())
                        return
            except Exception:
                pass

        # Route using the (possibly stripped) parsed_path
        if parsed_path.path == '/':
            self.send_root()
        elif parsed_path.path == '/health':
            self.send_health()
        elif parsed_path.path == '/callback':
            self.handle_oauth_callback()
        elif parsed_path.path == '/.well-known/openid-configuration':
            self.send_discovery_document()
        elif parsed_path.path == '/.well-known/oauth-authorization-server':
            self.send_oauth_authorization_server_metadata()
        elif parsed_path.path == '/authorize':
            self.handle_authorize()
        elif parsed_path.path == '/userinfo':
            self.send_userinfo()
        elif parsed_path.path == '/.well-known/jwks.json':
            self.send_jwks()
        elif parsed_path.path == '/device/verify':
            self.handle_device_verify_get()
        elif parsed_path.path.startswith('/pam-weblogin/login/'):
            session_id = parsed_path.path[len('/pam-weblogin/login/'):]
            self.handle_pam_weblogin_login_get(session_id)
        elif parsed_path.path.startswith('/test-token/'):
            # pass the full request path (including query string) so send_test_token
            # can parse query params correctly; translate path to routed form
            # rebuild a path that includes query but uses the routed path
            # orig_self_path contains original request (possibly with BASE_PATH)
            orig_self_path = self.path
            # if BASE_PATH is set, remove it from the original path before passing
            if BASE_PATH and orig_self_path.startswith(BASE_PATH):
                trimmed = orig_self_path[len(BASE_PATH):]
            else:
                trimmed = orig_self_path
            self.send_test_token(trimmed)
        else:
            logger.warning(f"404 Not Found: {parsed_path.path} from {client_ip}")
            self.send_response(404)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"error": "not_found"}).encode())

    def do_POST(self):
        """Handle POST requests"""
        parsed_path = urlparse(self.path)
        client_ip = self.client_address[0] if self.client_address else 'unknown'
        logger.info(f"POST {parsed_path.path} from {client_ip}")
        # strip BASE_PATH for routing if present
        orig_path = parsed_path.path
        if BASE_PATH and orig_path.startswith(BASE_PATH):
            routed_path = orig_path[len(BASE_PATH):] or '/'
            parsed_path = parsed_path._replace(path=routed_path)

        if parsed_path.path == '/token':
            self.send_token()
        elif parsed_path.path == '/introspect':
            self.send_introspect()
        elif parsed_path.path == '/register':
            self.handle_client_registration()
        elif parsed_path.path == '/authorize':
            self.handle_authorize_post()
        elif parsed_path.path == '/device':
            self.send_device_authorization()
        elif parsed_path.path == '/device/verify':
            self.handle_device_verify_post()
        elif parsed_path.path == '/pam-weblogin/start':
            self.send_pam_weblogin_start()
        elif parsed_path.path == '/pam-weblogin/check-pin':
            self.handle_pam_weblogin_check_pin()
        elif parsed_path.path.startswith('/pam-weblogin/login/'):
            session_id = parsed_path.path[len('/pam-weblogin/login/'):]
            self.handle_pam_weblogin_login_post(session_id)
        else:
            logger.warning(f"404 Not Found: {parsed_path.path} from {client_ip}")
            self.send_response(404)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"error": "not_found"}).encode())

    def do_OPTIONS(self):
        """CORS preflight for discovery / registration / token."""
        parsed_path = urlparse(self.path)
        orig_path = parsed_path.path
        if BASE_PATH and orig_path.startswith(BASE_PATH):
            routed_path = orig_path[len(BASE_PATH):] or '/'
        else:
            routed_path = orig_path
        allowed = {
            '/.well-known/openid-configuration',
            '/.well-known/oauth-authorization-server',
            '/.well-known/jwks.json',
            '/register',
            '/token',
            '/authorize',
            '/userinfo',
            '/introspect',
        }
        if routed_path in allowed:
            self.send_response(204)
            self.send_header('Access-Control-Allow-Origin', '*')
            self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
            self.send_header('Access-Control-Allow-Headers', 'Authorization, Content-Type')
            self.send_header('Access-Control-Max-Age', '86400')
            self.end_headers()
            return
        self.send_response(404)
        self.end_headers()
    
    def handle_authorize(self):
        """Handle authorization request - show login form"""
        parsed_path = urlparse(self.path)
        params = parse_authorize_query(parsed_path.query)
        client_ip = self.client_address[0] if self.client_address else 'unknown'

        client_id = params.get('client_id', [''])[0]
        redirect_uri = params.get('redirect_uri', [''])[0]
        state = params.get('state', [''])[0]
        response_type = params.get('response_type', [''])[0]
        code_challenge = params.get('code_challenge', [''])[0]
        code_challenge_method = params.get('code_challenge_method', [''])[0]
        scope = params.get('scope', [''])[0]
        nonce = params.get('nonce', [''])[0]
        if code_challenge and not code_challenge_method:
            code_challenge_method = "S256"

        logger.info(
            f"Authorization request from {client_ip} - client_id: {client_id}, "
            f"response_type: {response_type}, scope: {scope or 'openid'}, "
            f"nonce: {'set' if nonce else 'none'}"
        )

        if not redirect_uri:
            logger.error(f"Missing redirect_uri in authorization request from {client_ip}")
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"error": "invalid_request"}).encode())
            return

        client = get_client(client_id)
        if client_id and client is None and STRICT_CLIENT_AUTH:
            logger.error(f"Unknown client_id in authorization request from {client_ip}: {client_id}")
            self._send_json_error(400, {"error": "invalid_client", "error_description": "unknown client_id"})
            return
        if client and not client_redirect_allowed(client, redirect_uri):
            logger.error(f"redirect_uri not allowed for client {client_id} from {client_ip}")
            self._send_json_error(400, {
                "error": "invalid_request",
                "error_description": "redirect_uri not registered for this client",
            })
            return

        # Public / DCR clients must use PKCE S256
        if is_public_client(client):
            method = (code_challenge_method or '').upper()
            if not code_challenge or method != 'S256':
                logger.error(f"Public client requires PKCE S256 from {client_ip}")
                self._send_json_error(400, {
                    "error": "invalid_request",
                    "error_description": "public clients must use PKCE with code_challenge_method=S256",
                })
                return
        
        saved_userinfo = resolve_form_userinfo(self.headers.get('Cookie', ''), scopes=scope)

        # Render authorize template
        try:
            template = TEMPLATES.get_template('authorize.html')
            html = template.render(
                client_id=client_id,
                redirect_uri=redirect_uri,
                state=state,
                response_type=response_type,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                scope=scope,
                nonce=nonce,
                base_path=BASE_PATH,
                saved_userinfo=saved_userinfo,
                default_claims=_configured_default_claims(scope),
            )
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(html.encode())
            return
        except Exception as e:
            # Log the exception to aid debugging, then fallback to minimal inline form
            logger.exception("Failed to render 'authorize.html' template")
            html = f"<html><body><form method=\"POST\" action=\"{BASE_PATH + '/authorize' if BASE_PATH else '/authorize'}\"><input name=\"client_id\" value=\"{client_id}\"/></form></body></html>"
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(html.encode())
    
    def handle_authorize_post(self):
        """Handle login form submission"""
        client_ip = self.client_address[0] if self.client_address else 'unknown'

        # Read POST data
        content_length = int(self.headers.get('Content-Length', 0))
        post_data = self.rfile.read(content_length).decode('utf-8')
        post_params = parse_qs(post_data)

        # Read free-form userinfo JSON (preferred) or fall back to legacy username/roles
        userinfo_text = post_params.get('userinfo', [''])[0]
        username = ''
        roles = []
        custom_claims = {}

        if userinfo_text:
            try:
                parsed = json.loads(userinfo_text)
                if isinstance(parsed, dict):
                    custom_claims = _normalize_claim_keys(parsed)
                    # extract username/email if present
                    username = parsed.get('email') or parsed.get('sub') or ''
                    # extract groups/roles if present
                    groups = parsed.get('groups') or parsed.get('roles')
                    if isinstance(groups, list):
                        roles = groups
                    elif isinstance(groups, str):
                        roles = [g.strip() for g in groups.split(',') if g.strip()]
                else:
                    # invalid structure
                    logger.warning(f"Invalid userinfo JSON structure from {client_ip}")
            except Exception as e:
                logger.warning(f"Failed to parse userinfo JSON from {client_ip}: {e}")

        # legacy fallback: support username + roles fields for compatibility
        if not userinfo_text:
            username = post_params.get('username', [''])[0]
            roles_input = post_params.get('roles', ['admin'])[0]
            roles = [role.strip() for role in roles_input.split(',') if role.strip()]
            if not roles:
                roles = ['user']

        logger.info(f"Login attempt from {client_ip} - username: {username}, roles: {roles}")

        # Require at least a username/sub/email
        if username:
            # Get OAuth parameters from POST body (hidden form fields)
            client_id = post_params.get('client_id', [''])[0]
            redirect_uri = post_params.get('redirect_uri', [''])[0]
            state = post_params.get('state', [''])[0]
            code_challenge = post_params.get('code_challenge', [''])[0]
            code_challenge_method = post_params.get('code_challenge_method', [''])[0]
            scope = post_params.get('scope', [''])[0]
            nonce = post_params.get('nonce', [''])[0]
            if code_challenge and not code_challenge_method:
                code_challenge_method = "S256"

            client = get_client(client_id)
            if client_id and client is None and STRICT_CLIENT_AUTH:
                self._send_json_error(400, {"error": "invalid_client", "error_description": "unknown client_id"})
                return
            if client and not client_redirect_allowed(client, redirect_uri):
                self._send_json_error(400, {
                    "error": "invalid_request",
                    "error_description": "redirect_uri not registered for this client",
                })
                return
            if is_public_client(client):
                method = (code_challenge_method or '').upper()
                if not code_challenge or method != 'S256':
                    self._send_json_error(400, {
                        "error": "invalid_request",
                        "error_description": "public clients must use PKCE with code_challenge_method=S256",
                    })
                    return

            # Generate authorization code
            auth_code = secrets.token_urlsafe(32)

            # Store code with associated data (expires in 5 minutes)
            AUTH_CODES[auth_code] = {
                'client_id': client_id,
                'redirect_uri': redirect_uri,
                'code_challenge': code_challenge,
                'code_challenge_method': code_challenge_method,
                'scope': scope,
                'nonce': nonce,
                'username': username,
                'roles': roles,
                'custom_claims': custom_claims,
                'expires': datetime.now(timezone.utc) + timedelta(minutes=5)
            }

            redirect_url = build_authorization_redirect(redirect_uri, code=auth_code, state=state)
            logger.info(
                f"Login successful for {username} from {client_ip} - roles: {roles}, "
                f"redirecting to: {redirect_uri} (state_len={len(state)})"
            )

            # Set cookie with userinfo JSON for SSO-like prefill (encode safely)
            try:
                cookie_value = quote(json.dumps(custom_claims)) if custom_claims else quote(json.dumps({"sub": username, "email": username, "groups": roles}))
                cookie_path = BASE_PATH or '/'
                self.send_response(302)
                self.send_header('Location', redirect_url)
                self.send_header('Set-Cookie', f"mock_oidc_userinfo={cookie_value}; Path={cookie_path}; HttpOnly; SameSite=Lax")
                self.end_headers()
            except Exception:
                # Fallback to redirect without cookie if something goes wrong
                self.send_response(302)
                self.send_header('Location', redirect_url)
                self.end_headers()
        else:
            logger.warning(f"Login failed from {client_ip} - username is required")
            # Render error template if available
            try:
                template = TEMPLATES.get_template('error.html')
                html = template.render(base_path=BASE_PATH)
                self.send_response(401)
                self.send_header('Content-Type', 'text/html')
                self.end_headers()
                self.wfile.write(html.encode())
                return
            except Exception:
                self.send_response(401)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({"error": "username_required"}).encode())
                return

    def _send_json_error(self, status: int, body: dict):
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def send_device_authorization(self):
        """RFC 8628: POST /device — issue device_code and user_code."""
        client_ip = self.client_address[0] if self.client_address else 'unknown'
        content_length = int(self.headers.get('Content-Length', 0))
        post_data = self.rfile.read(content_length).decode('utf-8')
        params = parse_qs(post_data)
        client_id = params.get('client_id', [''])[0]
        if not client_id:
            logger.error(f"Device authorization missing client_id from {client_ip}")
            self._send_json_error(400, {"error": "invalid_request", "error_description": "client_id required"})
            return

        client, auth_err = _authenticate_client(self, params)
        if auth_err:
            self._send_json_error(401, {"error": auth_err})
            return
        client_id = client.get('client_id') or client_id

        user_code = None
        for _ in range(32):
            candidate = _generate_user_code()
            norm = _normalize_user_code(candidate)
            if norm not in USER_CODE_INDEX:
                user_code = candidate
                break
        if not user_code:
            logger.error(f"Could not allocate user_code from {client_ip}")
            self._send_json_error(500, {"error": "server_error"})
            return

        device_code = secrets.token_urlsafe(48)
        expires = datetime.now(timezone.utc) + timedelta(seconds=DEVICE_EXPIRES_SEC)
        poll_iv = DEVICE_POLL_INTERVAL if DEVICE_POLL_INTERVAL > 0 else 5

        DEVICE_GRANTS[device_code] = {
            'user_code': user_code,
            'client_id': client_id,
            'scope': params.get('scope', [''])[0],
            'expires': expires,
            'interval': DEVICE_POLL_INTERVAL,
            'last_poll_at': None,
            'status': 'pending',
            'username': None,
            'roles': [],
            'custom_claims': {},
        }
        USER_CODE_INDEX[_normalize_user_code(user_code)] = device_code

        verification_uri = public_url("/device/verify")
        verification_uri_complete = f"{verification_uri}?user_code={quote(user_code)}"
        body = {
            "device_code": device_code,
            "user_code": user_code,
            "verification_uri": verification_uri,
            "verification_uri_complete": verification_uri_complete,
            "expires_in": DEVICE_EXPIRES_SEC,
            "interval": poll_iv,
        }
        logger.info(f"Device authorization issued to {client_ip} user_code={user_code}")
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def handle_device_verify_get(self):
        """Browser: show verification form (RFC 8628 user interaction)."""
        parsed_path = urlparse(self.path)
        client_ip = self.client_address[0] if self.client_address else 'unknown'
        params = parse_qs(parsed_path.query)
        user_code_prefill = params.get('user_code', [''])[0]
        device_scope = _scope_from_device_user_code(user_code_prefill)

        saved_userinfo = resolve_form_userinfo(
            self.headers.get('Cookie', ''),
            scopes=device_scope,
        )

        try:
            template = TEMPLATES.get_template('device.html')
            html = template.render(
                base_path=BASE_PATH,
                user_code_prefill=user_code_prefill,
                saved_userinfo=saved_userinfo,
                default_claims=_configured_default_claims(device_scope),
            )
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(html.encode())
        except Exception as e:
            logger.exception("Failed to render device.html")
            self.send_response(500)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<html><body>device verify error</body></html>")

    def handle_device_verify_post(self):
        """Approve a pending device grant after user signs in."""
        client_ip = self.client_address[0] if self.client_address else 'unknown'
        content_length = int(self.headers.get('Content-Length', 0))
        post_data = self.rfile.read(content_length).decode('utf-8')
        post_params = parse_qs(post_data)

        raw_code = post_params.get('user_code', [''])[0]
        norm = _normalize_user_code(raw_code)
        device_code = USER_CODE_INDEX.get(norm)
        if not device_code or device_code not in DEVICE_GRANTS:
            logger.warning(f"Device verify unknown user_code from {client_ip}")
            self.send_response(400)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<html><body>Invalid or expired user code.</body></html>")
            return

        grant = DEVICE_GRANTS[device_code]
        if datetime.now(timezone.utc) > grant['expires']:
            del USER_CODE_INDEX[norm]
            del DEVICE_GRANTS[device_code]
            self.send_response(400)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<html><body>Invalid or expired user code.</body></html>")
            return

        if grant['status'] != 'pending':
            self.send_response(400)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<html><body>This code was already used.</body></html>")
            return

        userinfo_text = post_params.get('userinfo', [''])[0]
        username = ''
        roles = []
        custom_claims = {}

        if userinfo_text:
            try:
                parsed = json.loads(userinfo_text)
                if isinstance(parsed, dict):
                    custom_claims = _normalize_claim_keys(parsed)
                    username = parsed.get('email') or parsed.get('sub') or ''
                    groups = parsed.get('groups') or parsed.get('roles')
                    if isinstance(groups, list):
                        roles = groups
                    elif isinstance(groups, str):
                        roles = [g.strip() for g in groups.split(',') if g.strip()]
            except Exception as e:
                logger.warning(f"Failed to parse userinfo JSON from {client_ip}: {e}")

        if not userinfo_text:
            username = post_params.get('username', [''])[0]
            roles_input = post_params.get('roles', ['admin'])[0]
            roles = [role.strip() for role in roles_input.split(',') if role.strip()]
            if not roles:
                roles = ['user']

        if not username:
            self.send_response(401)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<html><body>Username / claims required.</body></html>")
            return

        grant['status'] = 'approved'
        grant['username'] = username
        grant['roles'] = roles
        grant['custom_claims'] = custom_claims
        del USER_CODE_INDEX[norm]

        cookie_value = quote(json.dumps(custom_claims)) if custom_claims else quote(json.dumps({"sub": username, "email": username, "groups": roles}))
        cookie_path = BASE_PATH or '/'
        try:
            template = TEMPLATES.get_template('device_success.html')
            body = template.render(
                base_path=BASE_PATH,
                username=username,
                groups=roles,
            ).encode('utf-8')
        except Exception:
            logger.exception("Failed to render device_success.html")
            body = b"<html><body><p>Device authorized. You may close this window.</p></body></html>"
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Set-Cookie', f"mock_oidc_userinfo={cookie_value}; Path={cookie_path}; HttpOnly; SameSite=Lax")
        self.end_headers()
        self.wfile.write(body)
        logger.info(f"Device grant approved for user {username} from {client_ip}")
    
    def send_health(self):
        """Liveness/readiness probe — JSON for orchestrators and Docker HEALTHCHECK."""
        client_ip = self.client_address[0] if self.client_address else 'unknown'
        logger.info(f"Health check from {client_ip}")
        body = {
            "status": "ok",
            "service": "mock-oidc",
            "issuer": ISSUER,
            "version": SERVICE_VERSION,
        }
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def send_root(self):
        """Landing page with links to discovery, authorize, and other entry points."""
        client_ip = self.client_address[0] if self.client_address else 'unknown'
        logger.info(f"Root page requested from {client_ip}")
        try:
            template = TEMPLATES.get_template('root.html')
            html = template.render(
                base_path=BASE_PATH,
                client_id=CLIENT_ID,
                client_secret=CLIENT_SECRET,
                issuer=ISSUER,
                callback_uri=oauth_callback_uri(),
                supported_scopes=supported_scopes(),
            )
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(html.encode())
        except Exception as e:
            logger.exception("Failed to render root.html")
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(
                f'<html><body><p>mock-oidc</p><p><a href="{BASE_PATH or ""}/health">health</a></p></body></html>'.encode()
            )

    def handle_oauth_callback(self):
        """OAuth redirect target: exchange code for tokens, show userinfo, introspect/refresh UI."""
        parsed_path = urlparse(self.path)
        params = parse_qs(parsed_path.query)
        client_ip = self.client_address[0] if self.client_address else 'unknown'

        code = params.get('code', [''])[0]
        state = params.get('state', [''])[0]
        oauth_err = params.get('error', [''])[0]
        oauth_err_desc = params.get('error_description', [''])[0]

        token_data = None
        userinfo_data = None
        access_claims = None
        exchange_error = None
        callback_uri = oauth_callback_uri()

        if oauth_err:
            logger.info(f"OAuth callback error from {client_ip}: {oauth_err}")
        elif code:
            try:
                token_data, userinfo_data = redeem_authorization_code_for_callback(code, callback_uri)
                at = token_data.get('access_token')
                if at:
                    try:
                        access_claims = jwt.decode(
                            at, RSA_PUBLIC_KEY, algorithms=['RS256'],
                            options={'verify_aud': False}
                        )
                    except Exception:
                        access_claims = None
            except ValueError as e:
                exchange_error = str(e)
                logger.warning(f"Callback token exchange failed: {exchange_error}")
            except Exception as e:
                exchange_error = str(e)
                logger.exception("Callback token exchange failed")

        try:
            template = TEMPLATES.get_template('callback.html')
            html = template.render(
                base_path=BASE_PATH,
                issuer=ISSUER,
                client_id=CLIENT_ID,
                client_secret=CLIENT_SECRET,
                callback_uri=callback_uri,
                oauth_error=oauth_err,
                oauth_error_description=oauth_err_desc,
                state=state,
                token_json=token_data,
                userinfo_json=userinfo_data,
                access_claims=access_claims,
                exchange_error=exchange_error,
            )
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(html.encode())
        except Exception:
            logger.exception("Failed to render callback.html")
            self.send_response(500)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(b"<html><body>callback error</body></html>")

    def _oauth_server_metadata(self) -> dict:
        """Shared OAuth/OIDC authorization server metadata (RFC 8414 + OIDC discovery)."""
        meta = {
            "issuer": ISSUER,
            "authorization_endpoint": public_url("/authorize"),
            "token_endpoint": public_url("/token"),
            "userinfo_endpoint": public_url("/userinfo"),
            "jwks_uri": public_url("/.well-known/jwks.json"),
            "device_authorization_endpoint": public_url("/device"),
            "response_types_supported": ["code", "token", "id_token"],
            "grant_types_supported": [
                "authorization_code",
                "client_credentials",
                "refresh_token",
                "urn:ietf:params:oauth:grant-type:device_code",
            ],
            "introspection_endpoint": public_url("/introspect"),
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "token_endpoint_auth_methods_supported": [
                "client_secret_basic",
                "client_secret_post",
                "none",
            ],
            "code_challenge_methods_supported": ["S256", "plain"],
            "scopes_supported": supported_scopes(),
            "claims_supported": supported_claims(),
        }
        if DCR_ENABLED:
            meta["registration_endpoint"] = public_url("/register")
        return meta

    def send_discovery_document(self):
        """Send OpenID Connect discovery document"""
        client_ip = self.client_address[0] if self.client_address else 'unknown'
        logger.info(f"Discovery document requested from {client_ip}")
        discovery = self._oauth_server_metadata()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(discovery, indent=2).encode())

    def send_oauth_authorization_server_metadata(self):
        """RFC 8414 OAuth 2.0 Authorization Server Metadata (used by MCP/Cursor AS discovery)."""
        client_ip = self.client_address[0] if self.client_address else 'unknown'
        logger.info(f"OAuth authorization server metadata requested from {client_ip}")
        meta = self._oauth_server_metadata()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(meta, indent=2).encode())

    def handle_client_registration(self):
        """RFC 7591 Dynamic Client Registration — public clients (auth method none)."""
        client_ip = self.client_address[0] if self.client_address else 'unknown'
        if not DCR_ENABLED:
            self._send_json_error(404, {"error": "not_found", "error_description": "registration disabled"})
            return

        content_length = int(self.headers.get('Content-Length', 0))
        raw = self.rfile.read(content_length) if content_length else b'{}'
        try:
            body = json.loads(raw.decode('utf-8') or '{}')
            if not isinstance(body, dict):
                raise ValueError('body must be a JSON object')
        except Exception as exc:
            logger.warning(f"DCR invalid JSON from {client_ip}: {exc}")
            self._send_json_error(400, {"error": "invalid_client_metadata", "error_description": "invalid JSON body"})
            return

        redirect_uris = body.get('redirect_uris')
        if redirect_uris is None:
            redirect_uris = list(_CURSOR_REDIRECT_URIS)
        if not isinstance(redirect_uris, list) or not redirect_uris or not all(isinstance(u, str) and u for u in redirect_uris):
            self._send_json_error(400, {
                "error": "invalid_redirect_uri",
                "error_description": "redirect_uris must be a non-empty array of strings",
            })
            return

        if not DCR_ALLOW_ANY_REDIRECT:
            allowed = set(dcr_allowed_redirect_uris())
            bad = [u for u in redirect_uris if u not in allowed]
            if bad:
                self._send_json_error(400, {
                    "error": "invalid_redirect_uri",
                    "error_description": f"redirect_uri not allowed: {bad[0]}",
                })
                return

        auth_method = body.get('token_endpoint_auth_method', 'none')
        if auth_method not in ('none', 'client_secret_post', 'client_secret_basic'):
            self._send_json_error(400, {
                "error": "invalid_client_metadata",
                "error_description": "unsupported token_endpoint_auth_method",
            })
            return

        grant_types = body.get('grant_types') or ['authorization_code', 'refresh_token']
        if not isinstance(grant_types, list):
            self._send_json_error(400, {"error": "invalid_client_metadata", "error_description": "grant_types must be an array"})
            return
        response_types = body.get('response_types') or ['code']
        if not isinstance(response_types, list):
            self._send_json_error(400, {"error": "invalid_client_metadata", "error_description": "response_types must be an array"})
            return

        client_id = secrets.token_urlsafe(24)
        client_secret = None
        if auth_method != 'none':
            client_secret = secrets.token_urlsafe(32)

        record = {
            'client_id': client_id,
            'client_secret': client_secret,
            'client_id_issued_at': int(datetime.now(timezone.utc).timestamp()),
            'client_name': body.get('client_name') or '',
            'redirect_uris': list(redirect_uris),
            'token_endpoint_auth_method': auth_method,
            'grant_types': list(grant_types),
            'response_types': list(response_types),
            'scope': body.get('scope') or ' '.join(supported_scopes()),
        }
        REGISTERED_CLIENTS[client_id] = record
        logger.info(
            f"DCR registered client {client_id} auth={auth_method} "
            f"redirects={redirect_uris} from {client_ip}"
        )

        response = {
            "client_id": client_id,
            "client_id_issued_at": record['client_id_issued_at'],
            "client_name": record['client_name'],
            "redirect_uris": record['redirect_uris'],
            "token_endpoint_auth_method": auth_method,
            "grant_types": record['grant_types'],
            "response_types": record['response_types'],
            "scope": record['scope'],
        }
        if client_secret is not None:
            response["client_secret"] = client_secret

        body_bytes = json.dumps(response).encode()
        self.send_response(201)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Pragma', 'no-cache')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Content-Length', str(len(body_bytes)))
        self.end_headers()
        self.wfile.write(body_bytes)

    def send_token(self):
        """Send access token and ID token"""
        client_ip = self.client_address[0] if self.client_address else 'unknown'

        # Read POST data
        content_length = int(self.headers.get('Content-Length', 0))
        post_data = self.rfile.read(content_length).decode('utf-8')
        params = parse_qs(post_data)

        grant_type = params.get('grant_type', [''])[0]
        logger.info(f"Token request from {client_ip} - grant_type: {grant_type}")

        issue_refresh = False
        scope = ''
        nonce = ''
        client_id = params.get('client_id', [''])[0] or CLIENT_ID

        if grant_type == 'authorization_code':
            # Handle authorization code flow
            code = params.get('code', [''])[0]

            if code not in AUTH_CODES:
                logger.error(f"Invalid authorization code from {client_ip}: {code[:10]}...")
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Access-Control-Allow-Origin', '*')
                self.end_headers()
                self.wfile.write(json.dumps({"error": "invalid_grant"}).encode())
                return

            code_data = AUTH_CODES[code]
            # Prefer client_id from the auth code for public-client PKCE exchanges
            if not params.get('client_id', [''])[0]:
                params = dict(params)
                params['client_id'] = [code_data.get('client_id', CLIENT_ID)]

            client, auth_err = _authenticate_client(self, params, optional_secret=True)
            if auth_err:
                self._send_json_error(401, {"error": auth_err})
                return

            # Check if code is expired
            if datetime.now(timezone.utc) > code_data['expires']:
                del AUTH_CODES[code]
                logger.warning(f"Expired authorization code from {client_ip}: {code[:10]}...")
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Access-Control-Allow-Origin', '*')
                self.end_headers()
                self.wfile.write(json.dumps({"error": "expired_token"}).encode())
                return

            redirect_uri = params.get('redirect_uri', [''])[0]
            if redirect_uri and code_data.get('redirect_uri') and redirect_uri != code_data.get('redirect_uri'):
                self._send_json_error(400, {"error": "invalid_grant", "error_description": "redirect_uri mismatch"})
                return

            code_client = code_data.get('client_id', CLIENT_ID)
            if client.get('client_id') != code_client:
                self._send_json_error(400, {"error": "invalid_grant", "error_description": "client_id mismatch"})
                return

            # Validate PKCE (RFC 7636) when code_challenge was used at authorize
            code_verifier = params.get('code_verifier', [''])[0]
            stored_challenge = code_data.get('code_challenge', '')
            stored_method = code_data.get('code_challenge_method', '')

            if is_public_client(client) or stored_challenge:
                if not code_verifier:
                    logger.error(f"PKCE validation failed from {client_ip}: missing code_verifier")
                    self._send_json_error(400, {"error": "invalid_grant", "error_description": "code_verifier required"})
                    return
                if not stored_challenge or not _verify_pkce(stored_challenge, stored_method, code_verifier):
                    logger.error(f"PKCE validation failed from {client_ip}: verifier does not match challenge")
                    self._send_json_error(400, {"error": "invalid_grant"})
                    return
                if is_public_client(client) and (stored_method or 'S256').upper() != 'S256':
                    self._send_json_error(400, {
                        "error": "invalid_grant",
                        "error_description": "public clients require PKCE S256",
                    })
                    return

            # Remove used code
            del AUTH_CODES[code]

            # Set user data for authorization code
            custom_claims = code_data.get('custom_claims', {}) or {}
            user_email = code_data.get('username', '')
            # allow custom claims to override the email/sub
            if isinstance(custom_claims, dict):
                user_email = custom_claims.get('email') or custom_claims.get('sub') or user_email
            user_roles = code_data.get('roles', [''])
            client_id = code_client
            scope = code_data.get('scope', '') or ''
            nonce = code_data.get('nonce', '') or ''
            logger.info(f"Token issued for {user_email} from {client_ip} - roles: {user_roles} scope={scope!r}")
            issue_refresh = should_issue_refresh_token(scope)

        elif grant_type == 'client_credentials':
            # Handle client credentials flow
            logger.info(f"Client credentials token request from {client_ip}")

            client, auth_err = _authenticate_client(self, params)
            if auth_err:
                self._send_json_error(401, {"error": auth_err})
                return
            if is_public_client(client):
                self._send_json_error(401, {
                    "error": "invalid_client",
                    "error_description": "public clients cannot use client_credentials",
                })
                return

            client_id = client.get('client_id') or CLIENT_ID

            # Set user data for client credentials
            user_email = client_id
            user_roles = [""]
            custom_claims = {}
            scope = params.get('scope', [''])[0]

            # Parse all form parameters for custom claims
            for param_name, param_values in params.items():
                param_value = param_values[0] if param_values else ""

                if param_name == 'scope' and param_value:
                    # Parse scope for roles (e.g., "roles:admin,user")
                    scope_parts = param_value.split()
                    for part in scope_parts:
                        if part.startswith('roles:'):
                            user_roles = part[6:].split(',')
                            break
                elif param_name in ['grant_type', 'client_id', 'client_secret']:
                    # Skip OAuth standard parameters
                    continue
                elif param_value:
                    # Add any other parameter as a custom claim
                    custom_claims[param_name] = param_value

            # Set email from custom claims if provided, otherwise use client_id
            if 'email' in custom_claims:
                user_email = custom_claims['email']
                del custom_claims['email']  # Remove from custom claims since it's handled separately

            logger.info(f"Client credentials token issued for {user_email} from {client_ip} - roles: {user_roles}")

        elif grant_type == 'refresh_token':
            refresh_token = params.get('refresh_token', [''])[0]
            if not refresh_token:
                self._send_json_error(400, {"error": "invalid_request", "error_description": "refresh_token required"})
                return

            client, auth_err = _authenticate_client(self, params)
            if auth_err:
                # refresh requires client_id; public clients authenticate with client_id only
                if not params.get('client_id', [''])[0]:
                    self._send_json_error(400, {"error": "invalid_request", "error_description": "refresh_token and client_id required"})
                    return
                self._send_json_error(401, {"error": auth_err})
                return

            client_id = client.get('client_id')

            rec = REFRESH_TOKENS.get(refresh_token)
            now_rt = datetime.now(timezone.utc)
            if not rec:
                logger.error(f"Unknown refresh_token from {client_ip}")
                self._send_json_error(400, {"error": "invalid_grant"})
                return
            if now_rt > rec['expires']:
                del REFRESH_TOKENS[refresh_token]
                self._send_json_error(400, {"error": "invalid_grant"})
                return
            if rec.get('client_id') != client_id:
                self._send_json_error(400, {"error": "invalid_grant"})
                return

            del REFRESH_TOKENS[refresh_token]
            user_email = rec['user_email']
            user_roles = rec['user_roles']
            custom_claims = dict(rec.get('custom_claims') or {})
            scope = rec.get('scope', '') or ''
            # Optional down-scope on refresh
            requested = params.get('scope', [''])[0]
            if requested:
                granted = set(_parse_scopes(scope))
                asked = _parse_scopes(requested)
                if asked and all(s in granted for s in asked):
                    scope = ' '.join(asked)
            logger.info(f"Refresh token exchanged for {user_email} from {client_ip}")
            issue_refresh = True

        elif grant_type == 'urn:ietf:params:oauth:grant-type:device_code':
            # RFC 8628 device authorization grant
            device_code = params.get('device_code', [''])[0]
            if not device_code:
                self._send_json_error(400, {"error": "invalid_request", "error_description": "device_code and client_id required"})
                return

            client, auth_err = _authenticate_client(self, params)
            if auth_err:
                if not params.get('client_id', [''])[0]:
                    self._send_json_error(400, {"error": "invalid_request", "error_description": "device_code and client_id required"})
                    return
                self._send_json_error(401, {"error": auth_err})
                return
            client_id = client.get('client_id')

            grant = DEVICE_GRANTS.get(device_code)
            if not grant:
                logger.error(f"Unknown device_code from {client_ip}")
                self._send_json_error(400, {"error": "invalid_grant"})
                return

            now = datetime.now(timezone.utc)
            if now > grant['expires']:
                DEVICE_GRANTS.pop(device_code, None)
                uc = grant.get('user_code', '')
                if uc:
                    USER_CODE_INDEX.pop(_normalize_user_code(uc), None)
                self._send_json_error(400, {"error": "expired_token", "error_description": "device session expired"})
                return

            if grant.get('client_id') != client_id:
                self._send_json_error(400, {"error": "invalid_grant"})
                return

            poll_iv = grant.get('interval', DEVICE_POLL_INTERVAL)
            if poll_iv and poll_iv > 0 and grant.get('last_poll_at') is not None:
                delta = (now - grant['last_poll_at']).total_seconds()
                if delta < poll_iv:
                    self._send_json_error(400, {"error": "slow_down", "error_description": "polling too frequently"})
                    return
            grant['last_poll_at'] = now

            if grant['status'] == 'pending':
                self._send_json_error(400, {"error": "authorization_pending", "error_description": "user has not yet completed authorization"})
                return
            if grant['status'] == 'denied':
                DEVICE_GRANTS.pop(device_code, None)
                self._send_json_error(400, {"error": "access_denied"})
                return

            # approved
            custom_claims = grant.get('custom_claims', {}) or {}
            user_email = grant.get('username', '')
            if isinstance(custom_claims, dict):
                user_email = custom_claims.get('email') or custom_claims.get('sub') or user_email
            user_roles = grant.get('roles', [''])
            client_id = grant.get('client_id', CLIENT_ID)
            scope = grant.get('scope', '') or ''
            DEVICE_GRANTS.pop(device_code, None)
            logger.info(f"Device code exchanged for token for {user_email} from {client_ip}")
            issue_refresh = should_issue_refresh_token(scope)

        else:
            logger.error(f"Unsupported grant type from {client_ip}: {grant_type}")
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            self.wfile.write(json.dumps({"error": "unsupported_grant_type"}).encode())
            return

        response = build_token_response(
            user_email, client_id, user_roles, custom_claims, issue_refresh, client_ip,
            scope=scope,
            nonce=nonce,
        )

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(response).encode())
    
    def send_userinfo(self):
        """Send user info"""
        client_ip = self.client_address[0] if self.client_address else 'unknown'

        # Check for Authorization header
        auth_header = self.headers.get('Authorization', '')

        if not auth_header.startswith('Bearer '):
            logger.error(f"Missing or invalid Authorization header from {client_ip}")
            self.send_response(401)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"error": "unauthorized"}).encode())
            return

        # Extract token
        token = auth_header[7:]  # Remove 'Bearer ' prefix

        # Decode and validate JWT token (we are the issuer; signature only, no aud check)
        try:
            payload = jwt.decode(
                token, RSA_PUBLIC_KEY, algorithms=["RS256"],
                options={"verify_aud": False}
            )
            
            # Check if token is expired
            exp = payload.get('exp', 0)
            if datetime.now(timezone.utc).timestamp() > exp:
                logger.warning(f"Expired token used from {client_ip}")
                self.send_response(401)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({"error": "token_expired"}).encode())
                return

            user_email = payload.get('email', '')
            logger.info(f"Userinfo request from {client_ip} for user: {user_email}")

            userinfo = {
                "sub": payload.get('sub', ''),
                "email": payload.get('email', ''),
                ROLES_CLAIM: payload.get(ROLES_CLAIM, []),
            }

            # Add any custom claims from the token (omit OAuth/JWT housekeeping)
            _skip = {'iss', 'sub', 'aud', 'exp', 'iat', 'nbf', 'jti', 'email', 'scope', 'client_id', 'nonce', ROLES_CLAIM}
            for key, value in payload.items():
                if key not in _skip:
                    userinfo[key] = value

        except jwt.ExpiredSignatureError:
            logger.warning(f"Expired JWT token used from {client_ip}")
            self.send_response(401)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"error": "token_expired"}).encode())
            return
        except jwt.InvalidTokenError as e:
            logger.error(f"Invalid JWT token used from {client_ip}: {str(e)}")
            self.send_response(401)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"error": "invalid_token"}).encode())
            return

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(userinfo).encode())
    
    def send_jwks(self):
        """Send JSON Web Key Set"""
        client_ip = self.client_address[0] if self.client_address else 'unknown'
        logger.info(f"JWKS requested from {client_ip}")

        jwks = {"keys": JWKS_KEYS}

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(jwks).encode())

    def send_introspect(self):
        """RFC 7662 OAuth 2.0 Token Introspection."""
        client_ip = self.client_address[0] if self.client_address else 'unknown'
        content_length = int(self.headers.get('Content-Length', 0))
        post_data = self.rfile.read(content_length).decode('utf-8')
        params = parse_qs(post_data)
        token = params.get('token', [''])[0]
        if not token:
            self._send_json_error(400, {"error": "invalid_request", "error_description": "token required"})
            return

        client, auth_err = _authenticate_client(self, params)
        if auth_err:
            self._send_json_error(401, {"error": auth_err})
            return

        now = datetime.now(timezone.utc)

        if token in REFRESH_TOKENS:
            rec = REFRESH_TOKENS[token]
            if now > rec['expires']:
                body = {"active": False}
            else:
                exp = int(rec['expires'].timestamp())
                cid = rec.get('client_id') or rec.get('audience')
                body = {
                    "active": True,
                    "token_type": "refresh_token",
                    "client_id": cid,
                    "username": rec.get('user_email'),
                    "sub": rec.get('user_email'),
                    "exp": exp,
                }
                if rec.get('scope'):
                    body['scope'] = rec['scope']
        else:
            try:
                payload = jwt.decode(
                    token, RSA_PUBLIC_KEY, algorithms=["RS256"],
                    options={"verify_aud": False}
                )
                exp = int(payload.get('exp', 0))
                if now.timestamp() > exp:
                    body = {"active": False}
                else:
                    aud = payload.get('aud')
                    if isinstance(aud, list):
                        aud = aud[0] if aud else None
                    body = {
                        "active": True,
                        "token_type": "access_token",
                        "client_id": payload.get('client_id') or aud,
                        "username": payload.get('email') or payload.get('sub'),
                        "sub": payload.get('sub'),
                        "exp": exp,
                        "iat": payload.get('iat'),
                        "iss": payload.get('iss'),
                        "aud": payload.get('aud'),
                    }
                    if payload.get('scope'):
                        body['scope'] = payload['scope']
                    # Pass through authorization / profile claims for G052/G069
                    # proxied introspection (AARC entitlements, etc.).
                    for claim in (
                        'email', 'name', 'preferred_username', 'groups', 'roles',
                        'eduperson_entitlement', 'entitlements', 'acr', 'amr',
                    ):
                        if claim in payload:
                            body[claim] = payload[claim]
            except jwt.InvalidTokenError:
                body = {"active": False}

        logger.info(f"Token introspection from {client_ip} active={body.get('active')}")
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def send_test_token(self, path):
        """Generate a test token for a specific user (for testing purposes)"""
        client_ip = self.client_address[0] if self.client_address else 'unknown'
        
        # Parse full path and extract username from the path component
        parsed_path = urlparse(path)
        parts = parsed_path.path.split('/')
        if len(parts) < 3:
            logger.error(f"Invalid test token path from {client_ip}: {path}")
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            self.wfile.write(json.dumps({"error": "invalid_path"}).encode())
            return

        username = parts[2]

        # Parse query parameters to get groups
        params = parse_qs(parsed_path.query)
        groups_param = params.get('groups', ['developer-group'])[0]  # Default to developer-group
        groups = [g.strip() for g in groups_param.split(',')]  # Support comma-separated groups
        
        logger.info(f"Test token requested for user '{username}' with groups {groups} from {client_ip}")
        
        # Generate token with specified groups (aud = ACCESS_TOKEN_AUDIENCE or client_id)
        now = datetime.now(timezone.utc)
        ttl = timedelta(seconds=ACCESS_TOKEN_TTL_SEC)
        aud_client = params.get('client_id', [CLIENT_ID])[0] or CLIENT_ID
        scope = params.get('scope', [''])[0]
        scope_str = _normalize_scope_string(scope)
        payload = {
            "iss": ISSUER,
            "sub": username,
            "aud": resolve_access_token_audience(aud_client),
            "client_id": aud_client,
            "email": username,
            "exp": int((now + ttl).timestamp()),
            "iat": int(now.timestamp()),
            "groups": groups  # OIDC standard claim; use SCIM group IDs
        }
        if scope_str:
            payload["scope"] = scope_str
        
        token = jwt.encode(
            payload, RSA_PRIVATE_KEY, algorithm="RS256",
            headers={"kid": JWT_KEY_ID}
        )
        
        # Store token data for /userinfo endpoint
        TOKEN_DATA[token] = {
            'username': username,
            'roles': ["admin", "user", "developer"],
            'expires': now + ttl
        }
        
        response = {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL_SEC
        }
        
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(response).encode())

    # ------------------------------------------------------------------ #
    #  pam-weblogin endpoints                                             #
    # ------------------------------------------------------------------ #

    def _pam_bearer_ok(self) -> bool:
        """Return True if the request carries a valid PAM Bearer token."""
        auth = self.headers.get('Authorization', '')
        if not auth.startswith('Bearer '):
            return False
        token = auth[len('Bearer '):]
        expected = PAM_TOKEN if PAM_TOKEN else CLIENT_SECRET
        return secrets.compare_digest(token, expected)

    def _proxy_pam_request(self, path: str, body_bytes: bytes, content_type: str):
        """Forward a PAM request to the upstream server.

        Returns (status_code: int, body: bytes, content_type: str).
        The caller is responsible for sending those values back to the client.
        """
        url = PAM_UPSTREAM_URL + path
        req = urllib.request.Request(
            url,
            data=body_bytes,
            method='POST',
            headers={
                'Authorization': f'Bearer {PAM_UPSTREAM_TOKEN}',
                'Content-Type': content_type or 'application/json',
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                resp_body = resp.read()
                resp_ct = resp.getheader('Content-Type', 'application/json')
                return resp.status, resp_body, resp_ct
        except urllib.error.HTTPError as exc:
            resp_body = exc.read()
            resp_ct = exc.headers.get('Content-Type', 'application/json')
            return exc.code, resp_body, resp_ct
        except Exception as exc:
            logger.error(f"PAM proxy error forwarding to {url}: {exc}")
            err = json.dumps({"error": "upstream_error", "error_description": str(exc)}).encode()
            return 502, err, 'application/json'

    def send_pam_weblogin_start(self):
        """POST /pam-weblogin/start — start a phishing-resistant PAM session."""
        client_ip = self.client_address[0] if self.client_address else 'unknown'

        if not self._pam_bearer_ok():
            self._send_json_error(401, {"error": "unauthorized", "error_description": "Bearer token required"})
            return

        content_length = int(self.headers.get('Content-Length', 0))
        raw_body = self.rfile.read(content_length) if content_length else b''

        # Proxy mode: forward request verbatim to upstream with upstream bearer token
        if PAM_UPSTREAM_URL:
            ct = self.headers.get('Content-Type', 'application/json')
            status, resp_body, resp_ct = self._proxy_pam_request('/pam-weblogin/start', raw_body, ct)
            logger.info(f"PAM proxy start → upstream status={status} from {client_ip}")
            self.send_response(status)
            self.send_header('Content-Type', resp_ct)
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            self.wfile.write(resp_body)
            return

        try:
            body = json.loads(raw_body.decode('utf-8')) if raw_body else {}
        except Exception:
            self._send_json_error(400, {"error": "invalid_request", "error_description": "Invalid JSON body"})
            return

        user_id = body.get('user_id', '')
        if not user_id:
            self._send_json_error(400, {"error": "invalid_request", "error_description": "user_id required"})
            return

        rhost = body.get('rhost', '')
        attribute = body.get('attribute', '')

        # Generate a short alphanumeric session_id and a 4-digit numeric PIN
        session_id = secrets.token_hex(6)  # 12-char hex
        pin = ''.join(str(secrets.randbelow(10)) for _ in range(4))

        expires = datetime.now(timezone.utc) + timedelta(seconds=PAM_SESSION_EXPIRES_SEC)
        PAM_SESSIONS[session_id] = {
            'user_id': user_id,
            'rhost': rhost,
            'attribute': attribute,
            'pin': pin,
            'expires': expires,
            'status': 'pending',   # pending | approved | timeout
            'username': None,
            'groups': [],
            'custom_claims': {},
        }

        login_url = public_url(f"/pam-weblogin/login/{session_id}")
        challenge = (
            f"Open the following URL to authenticate:\n"
            f"  {login_url}\n"
            f"After logging in, enter the verification code shown on screen.\n"
            f"Your verification code: {pin}"
        )

        logger.info(f"PAM weblogin session {session_id} started for user_id={user_id!r} from {client_ip}")
        self.send_response(201)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps({
            "session_id": session_id,
            "challenge": challenge,
            "cached": False,
            "info": f"Session expires in {PAM_SESSION_EXPIRES_SEC}s",
        }).encode())

    def handle_pam_weblogin_login_get(self, session_id: str):
        """GET /pam-weblogin/login/<session_id> — browser login page."""
        client_ip = self.client_address[0] if self.client_address else 'unknown'

        session = PAM_SESSIONS.get(session_id)
        if not session:
            self.send_response(404)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<html><body>Session not found or expired.</body></html>")
            return

        if datetime.now(timezone.utc) > session['expires']:
            session['status'] = 'timeout'
            self.send_response(410)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<html><body>This session has expired.</body></html>")
            return

        if session['status'] == 'approved':
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<html><body>Already authenticated for this session.</body></html>")
            return

        pam_overrides = {}
        user_id = session.get('user_id', '')
        if user_id:
            pam_email = user_id if '@' in user_id else f"{user_id}@example.com"
            pam_overrides = {'sub': pam_email, 'email': pam_email}
        saved_userinfo = resolve_form_userinfo(
            self.headers.get('Cookie', ''),
            scopes='openid',
            overrides=pam_overrides or None,
        )

        try:
            template = TEMPLATES.get_template('pam_weblogin_login.html')
            html = template.render(
                base_path=BASE_PATH,
                session_id=session_id,
                user_id=session['user_id'],
                saved_userinfo=saved_userinfo,
                default_claims=_configured_default_claims('openid'),
            )
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(html.encode())
        except Exception:
            logger.exception("Failed to render pam_weblogin_login.html")
            self.send_response(500)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<html><body>Internal server error.</body></html>")

    def handle_pam_weblogin_login_post(self, session_id: str):
        """POST /pam-weblogin/login/<session_id> — approve session after browser auth."""
        client_ip = self.client_address[0] if self.client_address else 'unknown'

        session = PAM_SESSIONS.get(session_id)
        if not session:
            self.send_response(404)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<html><body>Session not found or expired.</body></html>")
            return

        if datetime.now(timezone.utc) > session['expires']:
            session['status'] = 'timeout'
            self.send_response(410)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<html><body>This session has expired.</body></html>")
            return

        if session['status'] == 'approved':
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<html><body>Already authenticated for this session.</body></html>")
            return

        content_length = int(self.headers.get('Content-Length', 0))
        post_data = self.rfile.read(content_length).decode('utf-8')
        post_params = parse_qs(post_data)

        userinfo_text = post_params.get('userinfo', [''])[0]
        username = ''
        groups = []
        custom_claims = {}

        if userinfo_text:
            try:
                parsed = json.loads(userinfo_text)
                if isinstance(parsed, dict):
                    custom_claims = _normalize_claim_keys(parsed)
                    username = parsed.get('email') or parsed.get('sub') or ''
                    grps = parsed.get('groups') or parsed.get('roles')
                    if isinstance(grps, list):
                        groups = grps
                    elif isinstance(grps, str):
                        groups = [g.strip() for g in grps.split(',') if g.strip()]
            except Exception as e:
                logger.warning(f"PAM login: failed to parse userinfo JSON from {client_ip}: {e}")

        if not username:
            self.send_response(400)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<html><body>Username / claims required.</body></html>")
            return

        session['status'] = 'approved'
        session['username'] = username
        session['groups'] = groups
        session['custom_claims'] = custom_claims
        logger.info(f"PAM weblogin session {session_id} approved for {username!r} from {client_ip}")

        pin = session['pin']
        cookie_value = quote(json.dumps(custom_claims) if custom_claims else json.dumps({"sub": username, "email": username, "groups": groups}))
        cookie_path = BASE_PATH or '/'
        try:
            template = TEMPLATES.get_template('pam_weblogin_success.html')
            body = template.render(
                base_path=BASE_PATH,
                username=username,
                groups=groups,
                pin=pin,
            ).encode('utf-8')
        except Exception:
            logger.exception("Failed to render pam_weblogin_success.html")
            body = (
                f"<html><body><p>Authentication successful. Your verification code: <strong>{pin}</strong></p></body></html>"
            ).encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Set-Cookie', f"mock_oidc_userinfo={cookie_value}; Path={cookie_path}; HttpOnly; SameSite=Lax")
        self.end_headers()
        self.wfile.write(body)

    def handle_pam_weblogin_check_pin(self):
        """POST /pam-weblogin/check-pin — poll for result (called by PAM module)."""
        client_ip = self.client_address[0] if self.client_address else 'unknown'

        if not self._pam_bearer_ok():
            self._send_json_error(401, {"error": "unauthorized", "error_description": "Bearer token required"})
            return

        content_length = int(self.headers.get('Content-Length', 0))
        raw_body = self.rfile.read(content_length) if content_length else b''

        # Proxy mode: forward request verbatim to upstream with upstream bearer token
        if PAM_UPSTREAM_URL:
            ct = self.headers.get('Content-Type', 'application/json')
            status, resp_body, resp_ct = self._proxy_pam_request('/pam-weblogin/check-pin', raw_body, ct)
            logger.info(f"PAM proxy check-pin → upstream status={status} from {client_ip}")
            self.send_response(status)
            self.send_header('Content-Type', resp_ct)
            self.end_headers()
            self.wfile.write(resp_body)
            return

        try:
            body = json.loads(raw_body.decode('utf-8')) if raw_body else {}
        except Exception:
            self._send_json_error(400, {"error": "invalid_request", "error_description": "Invalid JSON body"})
            return

        session_id = body.get('session_id', '')
        pin = str(body.get('pin', ''))

        session = PAM_SESSIONS.get(session_id)
        if not session:
            self._send_json_error(404, {"error": "session_not_found"})
            return

        # Mark timeout if expired
        if datetime.now(timezone.utc) > session['expires']:
            session['status'] = 'timeout'

        status = session['status']

        if status == 'timeout':
            logger.info(f"PAM check-pin for {session_id}: TIMEOUT")
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"result": "TIMEOUT"}).encode())
            return

        if status != 'approved':
            # Still waiting for browser login
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"result": "FAIL", "reason": "pending"}).encode())
            return

        # Session approved — verify PIN
        if not secrets.compare_digest(pin, session['pin']):
            logger.warning(f"PAM check-pin for {session_id}: wrong PIN from {client_ip}")
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"result": "FAIL", "reason": "wrong_pin"}).encode())
            return

        # Success — clean up session
        username = session['username']
        groups = session['groups']
        custom_claims = session.get('custom_claims', {})
        PAM_SESSIONS.pop(session_id, None)
        logger.info(f"PAM check-pin for {session_id}: SUCCESS user={username!r}")
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps({
            "result": "SUCCESS",
            "username": username,
            "groups": groups,
            "claims": custom_claims,
        }).encode())


def cleanup_expired_tokens():
    """Clean up expired authorization codes and tokens"""
    now = datetime.now(timezone.utc)
    expired_codes = []
    expired_tokens = []
    expired_devices = []
    expired_refresh = []

    for code, data in AUTH_CODES.items():
        if now > data['expires']:
            expired_codes.append(code)

    for token, data in TOKEN_DATA.items():
        if now > data['expires']:
            expired_tokens.append(token)

    for device_code, data in DEVICE_GRANTS.items():
        if now > data['expires']:
            expired_devices.append(device_code)

    for rt, data in REFRESH_TOKENS.items():
        if now > data['expires']:
            expired_refresh.append(rt)

    for code in expired_codes:
        del AUTH_CODES[code]

    for token in expired_tokens:
        del TOKEN_DATA[token]

    for device_code in expired_devices:
        grant = DEVICE_GRANTS.pop(device_code, None)
        if grant and grant.get('user_code'):
            USER_CODE_INDEX.pop(_normalize_user_code(grant['user_code']), None)

    for rt in expired_refresh:
        del REFRESH_TOKENS[rt]

    if expired_codes or expired_tokens or expired_devices or expired_refresh:
        logger.info(
            f"Cleaned up {len(expired_codes)} auth codes, {len(expired_tokens)} tokens, "
            f"{len(expired_devices)} device grants, {len(expired_refresh)} refresh tokens"
        )

def main():
    """Start the OIDC Provider server"""
    logger.info("🔧 Starting OIDC Provider Server")
    logger.info("=" * 50)
    logger.info(f"Port: {PORT}")
    logger.info(f"Issuer: {ISSUER}")
    logger.info(f"Client ID: {CLIENT_ID}")
    logger.info(f"Client Secret: {CLIENT_SECRET}")
    logger.info(f"Roles Claim: {ROLES_CLAIM}")
    logger.info("Default claims per scope:")
    for scope_name, env_key, claims, source in _iter_default_claims_config():
        logger.info(f"  scope={scope_name!r} {env_key}={json.dumps(claims)} ({source})")
    logger.info(f"Strict client auth: {STRICT_CLIENT_AUTH}")
    logger.info(f"Access token audience: {ACCESS_TOKEN_AUDIENCE or '(client_id)'}")
    logger.info(f"DCR enabled: {DCR_ENABLED}")
    if DCR_ENABLED:
        logger.info(f"DCR allowed redirect URIs: {dcr_allowed_redirect_uris()}")
    logger.info("=" * 50)
    logger.info(f"Root: {ISSUER}/")
    logger.info(f"Health: {ISSUER}/health")
    logger.info(f"OAuth callback (demo): {oauth_callback_uri()}")
    logger.info(f"Discovery: {ISSUER}/.well-known/openid-configuration")
    logger.info(f"OAuth AS metadata: {ISSUER}/.well-known/oauth-authorization-server")
    if DCR_ENABLED:
        logger.info(f"Registration (DCR): {ISSUER}/register")
    logger.info(f"Token: {ISSUER}/token")
    logger.info(f"UserInfo: {ISSUER}/userinfo")
    logger.info(f"JWKS: {ISSUER}/.well-known/jwks.json")
    logger.info(f"Introspection: {ISSUER}/introspect")
    logger.info(f"Device authorization: {ISSUER}/device")
    logger.info(f"Device verify (browser): {ISSUER}/device/verify")
    for _scope, env_key, claims, source in _iter_default_claims_config():
        if source == 'built-in':
            logger.info(f"  # {env_key}={json.dumps(claims)}  (built-in; override to customize)")
        else:
            logger.info(f"  {env_key}={json.dumps(claims)}")
    logger.info("")
    logger.info("Press Ctrl+C to stop...")
    logger.info("")

    try:
        server = ThreadingHTTPServer(('0.0.0.0', PORT), OIDCHandler)
        logger.info("✓ Server started successfully")

        # Clean up expired tokens every 5 minutes
        import threading
        def periodic_cleanup():
            while True:
                import time
                time.sleep(300)  # 5 minutes
                cleanup_expired_tokens()

        cleanup_thread = threading.Thread(target=periodic_cleanup, daemon=True)
        cleanup_thread.start()
        logger.info("✓ Token cleanup thread started")

        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("🛑 Shutting down OIDC Provider server...")
        server.shutdown()
        logger.info("✓ Server stopped")
        sys.exit(0)
    except Exception as e:
        logger.error(f"❌ Fatal error: {e}", exc_info=True)
        sys.exit(1)

if __name__ == "__main__":
    main()
