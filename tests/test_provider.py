import base64
import hashlib
import os
import re
import secrets
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone

import jwt
import requests
import pytest

from http.server import ThreadingHTTPServer

from app import provider


@pytest.fixture(scope="module")
def running_server():
    provider.AUTH_CODES.clear()
    provider.TOKEN_DATA.clear()
    provider.DEVICE_GRANTS.clear()
    provider.USER_CODE_INDEX.clear()
    provider.REFRESH_TOKENS.clear()
    provider.PAM_SESSIONS.clear()
    provider.REGISTERED_CLIENTS.clear()
    provider.CODE_ISSUED_TOKENS.clear()
    provider.CONSUMED_AUTH_CODES.clear()
    provider.DEVICE_POLL_INTERVAL = 0  # skip slow_down between polls in tests

    server = ThreadingHTTPServer(('127.0.0.1', 0), provider.OIDCHandler)
    port = server.server_address[1]

    # Ensure provider uses the test server URL
    provider.PORT = port
    provider.ISSUER = f"http://127.0.0.1:{port}"

    # Existing tests use these client redirect URIs; production default is only /callback.
    os.environ['CLIENT_REDIRECT_URIS'] = ','.join([
        'https://example.com/callback',
        'https://example.com/cb',
        'http://127.0.0.1:33418/done',
        provider.oauth_callback_uri(),
    ])
    provider.STATIC_CLIENTS = provider._load_static_clients()

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.05)

    yield provider.ISSUER

    server.shutdown()
    server.server_close()
    thread.join(timeout=1)


def test_health_and_root(running_server):
    base = running_server

    h = requests.get(f"{base}/health")
    assert h.status_code == 200
    hj = h.json()
    assert hj.get("status") == "ok"
    assert hj.get("service") == "mock-oidc"
    assert hj.get("issuer") == provider.ISSUER
    assert "version" in hj

    root = requests.get(f"{base}/")
    assert root.status_code == 200
    assert "text/html" in root.headers.get("Content-Type", "")
    text = root.text.lower()
    assert "mock-oidc" in text
    assert "openid-configuration" in text
    assert 'scope-cb' in root.text
    assert 'signinlink' in text.replace('-', '')


def test_supported_scopes_and_claims(monkeypatch):
    monkeypatch.setenv('DEFAULT_CLAIMS_EMAIL', '{"email":"a@example.com","email_verified":true}')
    scopes = provider.supported_scopes()
    claims = provider.supported_claims()
    assert 'openid' in scopes
    assert 'offline_access' in scopes
    assert 'email' in scopes
    assert 'sub' in claims
    assert 'email' in claims
    assert 'email_verified' in claims
    assert claims == sorted(claims)
    assert all(c == c.lower() for c in claims)


def test_claim_keys_normalized_to_lowercase(monkeypatch):
    monkeypatch.setenv('DEFAULT_CLAIMS_PROFILE', '{"Name":"Test","Preferred_Username":"user"}')
    claims = provider._claims_for_scope('profile')
    assert 'name' in claims
    assert 'preferred_username' in claims
    assert 'Name' not in claims


def test_should_issue_refresh_token_offline_access():
    assert provider.should_issue_refresh_token('') is True
    assert provider.should_issue_refresh_token('openid') is False
    assert provider.should_issue_refresh_token('openid offline_access') is True
    assert provider.should_issue_refresh_token('openid profile offline_access') is True


def test_discovery_and_jwks(running_server):
    base = running_server

    # Discovery document
    r = requests.get(f"{base}/.well-known/openid-configuration")
    assert r.status_code == 200
    doc = r.json()
    assert doc.get('issuer') == provider.ISSUER
    assert 'token_endpoint' in doc
    assert doc.get('device_authorization_endpoint') == f"{provider.ISSUER}/device"
    assert 'urn:ietf:params:oauth:grant-type:device_code' in doc.get('grant_types_supported', [])
    assert doc.get('code_challenge_methods_supported') == ['S256', 'plain']
    assert doc.get('introspection_endpoint') == f"{provider.ISSUER}/introspect"
    assert 'refresh_token' in doc.get('grant_types_supported', [])
    assert doc.get('registration_endpoint') == f"{provider.ISSUER}/register"
    assert 'none' in doc.get('token_endpoint_auth_methods_supported', [])
    assert doc.get('scopes_supported') == provider.supported_scopes()
    assert doc.get('claims_supported') == provider.supported_claims()
    assert 'openid' in doc.get('scopes_supported', [])
    assert 'offline_access' in doc.get('scopes_supported', [])
    assert 'sub' in doc.get('claims_supported', [])

    # RFC 8414 AS metadata (Cursor/MCP discovery)
    as_meta = requests.get(f"{base}/.well-known/oauth-authorization-server")
    assert as_meta.status_code == 200
    as_doc = as_meta.json()
    assert as_doc.get('issuer') == provider.ISSUER
    assert as_doc.get('registration_endpoint') == f"{provider.ISSUER}/register"
    assert as_doc.get('authorization_endpoint') == doc.get('authorization_endpoint')

    # JWKS: RS256 bare key (kty, kid, alg, n, e — no x5c)
    r = requests.get(f"{base}/.well-known/jwks.json")
    assert r.status_code == 200
    jwks = r.json()
    keys = jwks.get('keys', [])
    assert isinstance(keys, list)
    assert len(keys) >= 1
    key = keys[0]
    assert key.get('kty') == 'RSA'
    assert key.get('alg') == 'RS256'
    assert 'n' in key and 'e' in key
    assert 'x5c' not in key


def test_configured_default_claims_openid_only():
    claims = provider._configured_default_claims('openid')
    assert claims == {'sub': '$uuid'}


def test_configured_default_claims_merges_scopes():
    claims = provider._configured_default_claims('openid email profile')
    assert claims['sub'] == '$uuid'
    assert claims['email'] == '$email'
    assert claims['name'] == '$name'
    assert claims['given_name'] == '$given_name'
    assert claims['family_name'] == '$family_name'
    for claim in provider._OIDC_PROFILE_CLAIM_NAMES:
        assert claim in claims


def test_default_userinfo_includes_full_profile_claims():
    info = provider.default_userinfo('openid profile')
    for claim in provider._OIDC_PROFILE_CLAIM_NAMES:
        assert claim in info, claim
        assert info[claim] not in (None, '', 0)
    assert isinstance(info['updated_at'], int)
    assert info['updated_at'] > 0


def test_empty_scope_defaults_to_openid():
    claims = provider._configured_default_claims('')
    assert claims == {'sub': '$uuid'}


def test_configured_default_claims_uses_env_json(monkeypatch):
    monkeypatch.setenv(
        'DEFAULT_CLAIMS_EMAIL',
        '{"email":"bob@example.com","email_verified":false}',
    )
    claims = provider._configured_default_claims('email')
    assert claims['email'] == 'bob@example.com'
    assert claims['email_verified'] is False


def test_default_userinfo_expands_uuid_placeholder(monkeypatch):
    monkeypatch.setenv('DEFAULT_CLAIMS_OPENID', '{"sub":"$uuid"}')
    info = provider.default_userinfo('openid')
    assert info['sub'] != '$uuid'
    assert len(info['sub']) == 36


def test_default_userinfo_expands_email_and_name_placeholders(monkeypatch):
    monkeypatch.setattr(provider, 'DEFAULT_EMAIL_DOMAIN', 'example.com')
    monkeypatch.setenv(
        'DEFAULT_CLAIMS_EMAIL',
        '{"email":"$email","email_verified":true}',
    )
    monkeypatch.setenv(
        'DEFAULT_CLAIMS_PROFILE',
        '{"name":"$name","given_name":"$given_name","family_name":"$family_name","preferred_username":"$given_name-$family_name"}',
    )
    info = provider.default_userinfo('openid email profile')
    assert info['email'].endswith('@example.com')
    assert re.fullmatch(r'[a-z]+-[a-z]+@example\.com', info['email'])
    local = info['email'].split('@', 1)[0]
    given, family = local.split('-', 1)
    assert info['given_name'] == given.capitalize()
    assert info['family_name'] == family.capitalize()
    assert info['name'] == f'{given.capitalize()} {family.capitalize()}'
    assert info['preferred_username'] == f'{info["given_name"]}-{info["family_name"]}'
    assert info['email'] != '$email'


def test_authorize_page_openid_scope_only(running_server):
    base = running_server
    r = requests.get(
        f"{base}/authorize",
        params={
            'client_id': provider.CLIENT_ID,
            'redirect_uri': 'https://example.com/callback',
            'response_type': 'code',
            'scope': 'openid',
        },
    )
    assert r.status_code == 200
    assert 'user@example.com' not in r.text


def test_authorize_page_uses_scope_default_claims(running_server, monkeypatch):
    monkeypatch.setenv('DEFAULT_CLAIMS_EMAIL', '{"email":"demo@example.com"}')
    base = running_server
    r = requests.get(
        f"{base}/authorize",
        params={
            'client_id': provider.CLIENT_ID,
            'redirect_uri': 'https://example.com/callback',
            'response_type': 'code',
            'scope': 'openid email',
        },
    )
    assert r.status_code == 200
    assert 'demo@example.com' in r.text


def test_device_verify_uses_scope_from_grant(running_server, monkeypatch):
    monkeypatch.setenv('DEFAULT_CLAIMS_EMAIL', '{"email":"device@example.com"}')
    base = running_server
    step = requests.post(
        f"{base}/device",
        data={
            'client_id': provider.CLIENT_ID,
            'client_secret': provider.CLIENT_SECRET,
            'scope': 'openid email',
        },
    )
    assert step.status_code == 200
    user_code = step.json()['user_code']
    r = requests.get(f"{base}/device/verify", params={'user_code': user_code})
    assert r.status_code == 200
    assert 'device@example.com' in r.text


def test_parse_authorize_query_preserves_opaque_plus_but_not_scope_spaces():
    q = provider.parse_authorize_query(
        'scope=openid+email&state=ab+cd&nonce=x%2By&code_challenge=p+q'
    )
    assert q['scope'][0] == 'openid email'
    assert q['state'][0] == 'ab+cd'
    assert q['nonce'][0] == 'x+y'
    assert q['code_challenge'][0] == 'p+q'


def test_authorization_redirect_encodes_state():
    loc = provider.build_authorization_redirect(
        'http://127.0.0.1:33418/done',
        code='abc',
        state='a+b/c=&x',
    )
    assert loc.startswith('http://127.0.0.1:33418/done?')
    q = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
    # parse_qs turns bare + into space; our builder must percent-encode so value survives
    assert q['code'][0] == 'abc'
    assert q['state'][0] == 'a+b/c=&x'
    assert '%2B' in loc or '%2b' in loc.lower()
    assert '%3D' in loc or '%3d' in loc.lower()


def test_state_roundtrip_with_special_characters(running_server):
    """VS Code / OAuth clients often use base64 state with +, /, = — must round-trip exactly."""
    base = running_server
    redirect_uri = 'http://127.0.0.1:33418/done'
    # Simulate a base64-ish state (includes +, /, =)
    state = 'abc+def/ghi=jkl'
    # Client may put raw '+' in the query; provider must not turn it into space
    r = requests.get(
        f"{base}/authorize",
        params={
            'client_id': provider.CLIENT_ID,
            'redirect_uri': redirect_uri,
            'response_type': 'code',
            'state': state,
            'scope': 'openid',
        },
    )
    assert r.status_code == 200

    r = requests.post(
        f"{base}/authorize",
        data={
            'username': 'state-user',
            'roles': 'admin',
            'client_id': provider.CLIENT_ID,
            'redirect_uri': redirect_uri,
            'state': state,
            'response_type': 'code',
            'scope': 'openid',
        },
        allow_redirects=False,
    )
    assert r.status_code == 302
    loc = r.headers['Location']
    returned = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)['state'][0]
    assert returned == state
    assert urllib.parse.urlparse(loc).path == '/done'


def test_nonce_returned_in_id_token(running_server):
    """OIDC: nonce from /authorize must appear on the ID token after code exchange."""
    base = running_server
    redirect_uri = 'https://example.com/callback'
    nonce = 'nonce-abc-123'

    r = requests.get(
        f"{base}/authorize",
        params={
            'client_id': provider.CLIENT_ID,
            'redirect_uri': redirect_uri,
            'response_type': 'code',
            'state': 'nonce-state',
            'scope': 'openid',
            'nonce': nonce,
        },
    )
    assert r.status_code == 200
    assert f'name="nonce" value="{nonce}"' in r.text or f"value=\"{nonce}\"" in r.text

    r = requests.post(
        f"{base}/authorize",
        data={
            'username': 'nonce-user',
            'roles': 'admin',
            'client_id': provider.CLIENT_ID,
            'redirect_uri': redirect_uri,
            'state': 'nonce-state',
            'response_type': 'code',
            'scope': 'openid',
            'nonce': nonce,
        },
        allow_redirects=False,
    )
    assert r.status_code == 302
    code = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers['Location']).query)['code'][0]

    tok = requests.post(
        f"{base}/token",
        data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': redirect_uri,
        },
    )
    assert tok.status_code == 200
    body = tok.json()
    id_claims = jwt.decode(
        body['id_token'], provider.RSA_PUBLIC_KEY, algorithms=['RS256'],
        audience=provider.CLIENT_ID,
    )
    assert id_claims.get('nonce') == nonce
    # Access tokens are separate from ID tokens; nonce is an ID Token claim only.

    # nonce must not leak into UserInfo
    ui = requests.get(
        f"{base}/userinfo",
        headers={'Authorization': f"Bearer {body['access_token']}"},
    )
    assert ui.status_code == 200
    assert 'nonce' not in ui.json()


def test_pkce_authorization_code_s256(running_server):
    base = running_server
    redirect_uri = 'https://example.com/callback'
    state = 'pkce-state'
    code_verifier = secrets.token_urlsafe(32)
    code_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode()).digest()
    ).decode().rstrip('=')

    r = requests.get(
        f"{base}/authorize",
        params={
            'client_id': provider.CLIENT_ID,
            'redirect_uri': redirect_uri,
            'response_type': 'code',
            'state': state,
            'code_challenge': code_challenge,
            'code_challenge_method': 'S256',
            'scope': 'openid profile',
        },
    )
    assert r.status_code == 200

    data = {
        'username': 'pkce-user',
        'roles': 'admin',
        'client_id': provider.CLIENT_ID,
        'redirect_uri': redirect_uri,
        'state': state,
        'response_type': 'code',
        'code_challenge': code_challenge,
        'code_challenge_method': 'S256',
        'scope': 'openid profile',
    }
    r = requests.post(f"{base}/authorize", data=data, allow_redirects=False)
    assert r.status_code == 302
    q = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers['Location']).query)
    code = q['code'][0]

    bad = requests.post(
        f"{base}/token",
        data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': redirect_uri,
            'code_verifier': 'wrong-verifier',
        },
    )
    assert bad.status_code == 400
    assert bad.json().get('error') == 'invalid_grant'

    token_resp = requests.post(
        f"{base}/token",
        data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': redirect_uri,
            'code_verifier': code_verifier,
        },
    )
    assert token_resp.status_code == 200
    body = token_resp.json()
    assert 'refresh_token' not in body  # offline_access not requested
    assert body.get('scope') == 'openid profile'
    access_token = body['access_token']
    decoded = jwt.decode(
        access_token, provider.RSA_PUBLIC_KEY, algorithms=['RS256'],
        audience=provider.CLIENT_ID,
    )
    assert decoded.get('sub') == 'pkce-user'
    assert decoded.get('scope') == 'openid profile'
    assert decoded.get('client_id') == provider.CLIENT_ID


def test_dynamic_client_registration_and_pkce_flow(running_server):
    """RFC 7591 public client → authorize with PKCE S256 → token with scope claim."""
    base = running_server
    provider.REGISTERED_CLIENTS.clear()

    reg = requests.post(
        f"{base}/register",
        json={
            'client_name': 'cursor-mcp',
            'redirect_uris': [
                'http://localhost:8787/callback',
                'https://www.cursor.com/agents/mcp/oauth/callback',
            ],
            'token_endpoint_auth_method': 'none',
            'grant_types': ['authorization_code', 'refresh_token'],
            'response_types': ['code'],
            'scope': 'openid offline_access profile',
        },
    )
    assert reg.status_code == 201
    client = reg.json()
    assert client['token_endpoint_auth_method'] == 'none'
    assert 'client_secret' not in client
    client_id = client['client_id']
    assert client_id in provider.REGISTERED_CLIENTS

    # Reject unknown redirect_uri on registration
    bad_reg = requests.post(
        f"{base}/register",
        json={
            'redirect_uris': ['https://evil.example/callback'],
            'token_endpoint_auth_method': 'none',
        },
    )
    assert bad_reg.status_code == 400
    assert bad_reg.json().get('error') == 'invalid_redirect_uri'

    # Public client without PKCE must fail
    no_pkce = requests.get(
        f"{base}/authorize",
        params={
            'client_id': client_id,
            'redirect_uri': 'http://localhost:8787/callback',
            'response_type': 'code',
            'scope': 'openid offline_access',
        },
    )
    assert no_pkce.status_code == 400
    assert no_pkce.json().get('error') == 'invalid_request'

    redirect_uri = 'http://localhost:8787/callback'
    code_verifier = secrets.token_urlsafe(48)
    code_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode()).digest()
    ).decode().rstrip('=')
    scope = 'openid offline_access profile'

    r = requests.get(
        f"{base}/authorize",
        params={
            'client_id': client_id,
            'redirect_uri': redirect_uri,
            'response_type': 'code',
            'state': 'dcr-state',
            'code_challenge': code_challenge,
            'code_challenge_method': 'S256',
            'scope': scope,
        },
    )
    assert r.status_code == 200

    r = requests.post(
        f"{base}/authorize",
        data={
            'username': 'cursor-user',
            'roles': 'developer',
            'client_id': client_id,
            'redirect_uri': redirect_uri,
            'state': 'dcr-state',
            'response_type': 'code',
            'code_challenge': code_challenge,
            'code_challenge_method': 'S256',
            'scope': scope,
        },
        allow_redirects=False,
    )
    assert r.status_code == 302
    code = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers['Location']).query)['code'][0]

    tok = requests.post(
        f"{base}/token",
        data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': redirect_uri,
            'client_id': client_id,
            'code_verifier': code_verifier,
        },
    )
    assert tok.status_code == 200
    body = tok.json()
    assert 'refresh_token' in body
    assert body.get('scope') == scope
    decoded = jwt.decode(
        body['access_token'], provider.RSA_PUBLIC_KEY, algorithms=['RS256'],
        audience=client_id,
    )
    assert decoded.get('scope') == scope
    assert decoded.get('sub') == 'cursor-user'
    assert decoded.get('aud') == client_id
    assert decoded.get('client_id') == client_id

    # Refresh without client_secret (public client)
    refreshed = requests.post(
        f"{base}/token",
        data={
            'grant_type': 'refresh_token',
            'refresh_token': body['refresh_token'],
            'client_id': client_id,
        },
    )
    assert refreshed.status_code == 200
    assert refreshed.json().get('scope') == scope
    assert 'refresh_token' in refreshed.json()


def test_access_token_audience_override(running_server, monkeypatch):
    base = running_server
    monkeypatch.setattr(provider, 'ACCESS_TOKEN_AUDIENCE', 'https://api.example/resource')

    redirect_uri = 'https://example.com/callback'
    r = requests.post(
        f"{base}/authorize",
        data={
            'username': 'aud-user',
            'roles': 'admin',
            'client_id': provider.CLIENT_ID,
            'redirect_uri': redirect_uri,
            'state': 'aud',
            'response_type': 'code',
            'scope': 'openid profile',
        },
        allow_redirects=False,
    )
    assert r.status_code == 302
    code = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers['Location']).query)['code'][0]
    tok = requests.post(
        f"{base}/token",
        data={'grant_type': 'authorization_code', 'code': code, 'redirect_uri': redirect_uri},
    )
    assert tok.status_code == 200
    decoded = jwt.decode(
        tok.json()['access_token'], provider.RSA_PUBLIC_KEY, algorithms=['RS256'],
        audience='https://api.example/resource',
    )
    assert decoded.get('aud') == 'https://api.example/resource'
    assert decoded.get('client_id') == provider.CLIENT_ID
    assert decoded.get('scope') == 'openid profile'
    monkeypatch.setattr(provider, 'ACCESS_TOKEN_AUDIENCE', '')


def test_authorization_code_flow_and_userinfo(running_server):
    base = running_server

    redirect_uri = 'https://example.com/callback'
    state = 'teststate123'

    # Step 1: GET authorization page
    params = {
        'client_id': provider.CLIENT_ID,
        'redirect_uri': redirect_uri,
        'response_type': 'code',
        'state': state,
    }
    r = requests.get(f"{base}/authorize", params=params)
    assert r.status_code == 200
    assert '<form' in r.text

    # Step 2: POST login form to /authorize -> expect redirect with code
    data = {
        'username': 'alice',
        'roles': 'admin,dev',
        'client_id': provider.CLIENT_ID,
        'redirect_uri': redirect_uri,
        'state': state,
        'response_type': 'code',
    }
    r = requests.post(f"{base}/authorize", data=data, allow_redirects=False)
    assert r.status_code == 302
    loc = r.headers['Location']
    q = urllib.parse.urlparse(loc).query
    code = urllib.parse.parse_qs(q)['code'][0]

    # Step 3: Exchange code for token
    token_resp = requests.post(f"{base}/token", data={
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': redirect_uri,
    })
    assert token_resp.status_code == 200
    token_json = token_resp.json()
    assert 'access_token' in token_json

    access_token = token_json['access_token']

    # Validate JWT (RS256, public key); aud must be the initiating client_id
    decoded = jwt.decode(
        access_token, provider.RSA_PUBLIC_KEY, algorithms=['RS256'],
        audience=provider.CLIENT_ID
    )
    assert decoded.get('sub') == 'alice'
    assert decoded.get('aud') == provider.CLIENT_ID
    assert 'groups' in decoded or provider.ROLES_CLAIM in decoded

    # Step 4: Call userinfo
    ui = requests.get(f"{base}/userinfo", headers={'Authorization': f'Bearer {access_token}'})
    assert ui.status_code == 200
    ui_json = ui.json()
    assert ui_json.get('email') == 'alice'


def test_client_credentials_flow(running_server):
    base = running_server

    # Request token using client credentials and scope containing roles
    data = {
        'grant_type': 'client_credentials',
        'scope': 'roles:admin,service',
        'email': 'service@example.com',
    }
    r = requests.post(f"{base}/token", auth=(provider.CLIENT_ID, provider.CLIENT_SECRET), data=data)
    assert r.status_code == 200
    tok = r.json().get('access_token')
    assert tok

    decoded = jwt.decode(
        tok, provider.RSA_PUBLIC_KEY, algorithms=['RS256'],
        audience=provider.CLIENT_ID
    )
    assert decoded.get('aud') == provider.CLIENT_ID
    # roles claim may be in the configured ROLES_CLAIM
    roles = decoded.get(provider.ROLES_CLAIM, [])
    assert 'admin' in roles or 'service' in roles


def test_test_token_endpoint(running_server):
    base = running_server

    r = requests.get(f"{base}/test-token/bob?groups=admin,dev")
    assert r.status_code == 200
    tok = r.json().get('access_token')
    assert tok
    decoded = jwt.decode(
        tok, provider.RSA_PUBLIC_KEY, algorithms=['RS256'],
        audience=provider.CLIENT_ID
    )
    assert decoded.get('sub') == 'bob'
    assert decoded.get('aud') == provider.CLIENT_ID  # default when no client_id in query
    assert decoded.get('groups') == ['admin', 'dev']

    # Optional client_id query param sets aud
    r2 = requests.get(f"{base}/test-token/carol?groups=user&client_id=my-app")
    assert r2.status_code == 200
    decoded2 = jwt.decode(
        r2.json()['access_token'], provider.RSA_PUBLIC_KEY, algorithms=['RS256'],
        audience='my-app'
    )
    assert decoded2.get('aud') == 'my-app'
    assert decoded2.get('sub') == 'carol'


def test_device_code_flow(running_server):
    base = running_server

    r = requests.post(
        f"{base}/device",
        data={"client_id": provider.CLIENT_ID, "client_secret": provider.CLIENT_SECRET},
    )
    assert r.status_code == 200
    body = r.json()
    device_code = body["device_code"]
    user_code = body["user_code"]
    assert body.get("verification_uri") == f"{base}/device/verify"
    assert "user_code=" in body.get("verification_uri_complete", "")

    pending = requests.post(
        f"{base}/token",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": device_code,
            "client_id": provider.CLIENT_ID,
            "client_secret": provider.CLIENT_SECRET,
        },
    )
    assert pending.status_code == 400
    assert pending.json().get("error") == "authorization_pending"

    ok = requests.post(
        f"{base}/device/verify",
        data={"user_code": user_code, "username": "devuser", "roles": "admin,dev"},
    )
    assert ok.status_code == 200

    token_resp = requests.post(
        f"{base}/token",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": device_code,
            "client_id": provider.CLIENT_ID,
            "client_secret": provider.CLIENT_SECRET,
        },
    )
    assert token_resp.status_code == 200
    access = token_resp.json()["access_token"]
    decoded = jwt.decode(
        access, provider.RSA_PUBLIC_KEY, algorithms=["RS256"], audience=provider.CLIENT_ID
    )
    assert decoded.get("sub") == "devuser"
    assert decoded.get("aud") == provider.CLIENT_ID


def test_refresh_token_and_introspection(running_server):
    base = running_server
    redirect_uri = 'https://example.com/callback'
    state = 'rt-state'

    r = requests.get(
        f"{base}/authorize",
        params={
            'client_id': provider.CLIENT_ID,
            'redirect_uri': redirect_uri,
            'response_type': 'code',
            'state': state,
        },
    )
    assert r.status_code == 200

    r = requests.post(
        f"{base}/authorize",
        data={
            'username': 'refresh-user',
            'roles': 'admin',
            'client_id': provider.CLIENT_ID,
            'redirect_uri': redirect_uri,
            'state': state,
            'response_type': 'code',
        },
        allow_redirects=False,
    )
    assert r.status_code == 302
    code = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers['Location']).query)['code'][0]

    tok = requests.post(
        f"{base}/token",
        data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': redirect_uri,
        },
    )
    assert tok.status_code == 200
    body = tok.json()
    assert 'refresh_token' in body
    access_token = body['access_token']
    refresh_token = body['refresh_token']

    intro_a = requests.post(
        f"{base}/introspect",
        data={
            'token': access_token,
            'client_id': provider.CLIENT_ID,
            'client_secret': provider.CLIENT_SECRET,
        },
    )
    assert intro_a.status_code == 200
    ja = intro_a.json()
    assert ja.get('active') is True
    assert ja.get('token_type') == 'access_token'
    assert ja.get('client_id') == provider.CLIENT_ID

    intro_r = requests.post(
        f"{base}/introspect",
        data={
            'token': refresh_token,
            'client_id': provider.CLIENT_ID,
            'client_secret': provider.CLIENT_SECRET,
        },
    )
    assert intro_r.json().get('active') is True
    assert intro_r.json().get('token_type') == 'refresh_token'

    intro_bad = requests.post(
        f"{base}/introspect",
        data={
            'token': 'not-a-valid-token',
            'client_id': provider.CLIENT_ID,
            'client_secret': provider.CLIENT_SECRET,
        },
    )
    assert intro_bad.json().get('active') is False

    refreshed = requests.post(
        f"{base}/token",
        data={
            'grant_type': 'refresh_token',
            'refresh_token': refresh_token,
            'client_id': provider.CLIENT_ID,
            'client_secret': provider.CLIENT_SECRET,
        },
    )
    assert refreshed.status_code == 200
    body2 = refreshed.json()
    assert body2['refresh_token'] != refresh_token
    assert 'access_token' in body2

    stale = requests.post(
        f"{base}/token",
        data={
            'grant_type': 'refresh_token',
            'refresh_token': refresh_token,
            'client_id': provider.CLIENT_ID,
            'client_secret': provider.CLIENT_SECRET,
        },
    )
    assert stale.status_code == 400
    assert stale.json().get('error') == 'invalid_grant'


def test_introspect_passes_entitlement_claims(running_server):
    """RFC 7662 responses must surface AARC entitlements for G052/G069 AT-P."""
    import json as _json

    base = running_server
    redirect_uri = 'https://example.com/callback'
    entitlement = 'urn:mace:example.org:group:admins'
    userinfo = _json.dumps({
        'sub': 'entitlement-user',
        'email': 'entitlement-user@example.com',
        'groups': ['admins'],
        'eduperson_entitlement': [entitlement],
        'entitlements': [entitlement],
    })

    r = requests.post(
        f"{base}/authorize",
        data={
            'userinfo': userinfo,
            'client_id': provider.CLIENT_ID,
            'redirect_uri': redirect_uri,
            'state': 'ent-state',
            'response_type': 'code',
            'scope': 'openid profile',
        },
        allow_redirects=False,
    )
    assert r.status_code == 302
    code = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers['Location']).query)['code'][0]

    tok = requests.post(
        f"{base}/token",
        data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': redirect_uri,
            'client_id': provider.CLIENT_ID,
            'client_secret': provider.CLIENT_SECRET,
        },
    )
    assert tok.status_code == 200
    access_token = tok.json()['access_token']

    intro = requests.post(
        f"{base}/introspect",
        data={
            'token': access_token,
            'client_id': provider.CLIENT_ID,
            'client_secret': provider.CLIENT_SECRET,
        },
    )
    assert intro.status_code == 200
    body = intro.json()
    assert body.get('active') is True
    assert body.get('eduperson_entitlement') == [entitlement]
    assert body.get('entitlements') == [entitlement]
    assert 'admins' in (body.get('groups') or [])


def test_root_callback_uri_and_oauth_callback_page(running_server):
    base = running_server
    cb = provider.oauth_callback_uri()
    assert cb == f"{base}/callback"

    root = requests.get(f"{base}/")
    assert cb.replace("&", "&amp;") in root.text or cb in root.text
    assert "device" in root.text.lower()

    err = requests.get(f"{base}/callback", params={"error": "access_denied", "error_description": "nope"})
    assert err.status_code == 200
    assert "access_denied" in err.text

    r = requests.get(
        f"{base}/authorize",
        params={
            "client_id": provider.CLIENT_ID,
            "redirect_uri": cb,
            "response_type": "code",
            "state": "cb-state",
        },
    )
    assert r.status_code == 200
    r = requests.post(
        f"{base}/authorize",
        data={
            "username": "callback-user",
            "roles": "admin",
            "client_id": provider.CLIENT_ID,
            "redirect_uri": cb,
            "state": "cb-state",
            "response_type": "code",
        },
        allow_redirects=False,
    )
    assert r.status_code == 302
    loc = r.headers["Location"]
    r2 = requests.get(loc)
    assert r2.status_code == 200
    assert "callback-user" in r2.text or "access_token" in r2.text


def test_public_url_ignores_hostname_misconfigured_base_path():
    """BASE_PATH must be a path (e.g. /oidc), not the host name."""
    orig_issuer, orig_bp = provider.ISSUER, provider.BASE_PATH
    try:
        provider.ISSUER = "https://oidc.apps.fried-air.com"
        provider.BASE_PATH = "/oidc.apps.fried-air.com"
        assert provider.public_url("/callback") == "https://oidc.apps.fried-air.com/callback"
    finally:
        provider.ISSUER = orig_issuer
        provider.BASE_PATH = orig_bp


def test_public_url_no_duplicate_when_issuer_includes_mount_path():
    orig_issuer, orig_bp = provider.ISSUER, provider.BASE_PATH
    try:
        provider.ISSUER = "https://oidc.apps.fried-air.com/oidc"
        provider.BASE_PATH = "/oidc"
        assert provider.public_url("/callback") == "https://oidc.apps.fried-air.com/oidc/callback"
    finally:
        provider.ISSUER = orig_issuer
        provider.BASE_PATH = orig_bp


def test_public_url_mount_path_only_on_base_path():
    orig_issuer, orig_bp = provider.ISSUER, provider.BASE_PATH
    try:
        provider.ISSUER = "https://oidc.apps.fried-air.com"
        provider.BASE_PATH = "/oidc"
        assert provider.public_url("/callback") == "https://oidc.apps.fried-air.com/oidc/callback"
    finally:
        provider.ISSUER = orig_issuer
        provider.BASE_PATH = orig_bp


def test_pam_weblogin_flow(running_server):
    """Full pam-weblogin phishing-resistant flow."""
    base = running_server
    bearer = provider.CLIENT_SECRET

    # -----------------------------------------------------------------
    # 1. Start a session
    # -----------------------------------------------------------------
    r = requests.post(
        f"{base}/pam-weblogin/start",
        headers={"Authorization": f"Bearer {bearer}", "Content-Type": "application/json"},
        json={"user_id": "alice@example.com", "rhost": "10.0.0.1"},
    )
    assert r.status_code == 201
    body = r.json()
    session_id = body["session_id"]
    challenge = body["challenge"]
    assert session_id
    assert "pam-weblogin/login/" in challenge
    # PIN is the last space-separated token on the last line of the challenge
    pin = challenge.strip().split()[-1]
    assert len(pin) == 4 and pin.isdigit()

    # -----------------------------------------------------------------
    # 2. check-pin before browser login → FAIL (pending)
    # -----------------------------------------------------------------
    r = requests.post(
        f"{base}/pam-weblogin/check-pin",
        headers={"Authorization": f"Bearer {bearer}", "Content-Type": "application/json"},
        json={"session_id": session_id, "pin": pin},
    )
    assert r.status_code == 200
    assert r.json()["result"] == "FAIL"
    assert r.json().get("reason") == "pending"

    # -----------------------------------------------------------------
    # 3. GET the browser login page
    # -----------------------------------------------------------------
    r = requests.get(f"{base}/pam-weblogin/login/{session_id}")
    assert r.status_code == 200
    assert "text/html" in r.headers["Content-Type"]
    assert "pam-weblogin" in r.text.lower() or "sign" in r.text.lower()

    # -----------------------------------------------------------------
    # 4. POST browser login (approve the session)
    # -----------------------------------------------------------------
    import json as _json
    userinfo = _json.dumps({"sub": "alice@example.com", "email": "alice@example.com", "groups": ["staff"]})
    r = requests.post(
        f"{base}/pam-weblogin/login/{session_id}",
        data={"userinfo": userinfo},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        allow_redirects=False,
    )
    assert r.status_code == 200
    assert pin in r.text  # PIN shown on success page

    # -----------------------------------------------------------------
    # 5. check-pin with wrong PIN → FAIL
    # -----------------------------------------------------------------
    wrong_pin = "0000" if pin != "0000" else "1111"
    r = requests.post(
        f"{base}/pam-weblogin/check-pin",
        headers={"Authorization": f"Bearer {bearer}", "Content-Type": "application/json"},
        json={"session_id": session_id, "pin": wrong_pin},
    )
    assert r.status_code == 200
    assert r.json()["result"] == "FAIL"

    # -----------------------------------------------------------------
    # 6. check-pin with correct PIN → SUCCESS
    # -----------------------------------------------------------------
    r = requests.post(
        f"{base}/pam-weblogin/check-pin",
        headers={"Authorization": f"Bearer {bearer}", "Content-Type": "application/json"},
        json={"session_id": session_id, "pin": pin},
    )
    assert r.status_code == 200
    resp = r.json()
    assert resp["result"] == "SUCCESS"
    assert resp["username"] == "alice@example.com"
    assert "staff" in resp["groups"]

    # -----------------------------------------------------------------
    # 7. After SUCCESS the session is removed → 404
    # -----------------------------------------------------------------
    r = requests.post(
        f"{base}/pam-weblogin/check-pin",
        headers={"Authorization": f"Bearer {bearer}", "Content-Type": "application/json"},
        json={"session_id": session_id, "pin": pin},
    )
    assert r.status_code == 404

    # -----------------------------------------------------------------
    # 8. No bearer token → 401
    # -----------------------------------------------------------------
    r = requests.post(
        f"{base}/pam-weblogin/start",
        headers={"Content-Type": "application/json"},
        json={"user_id": "bob@example.com"},
    )
    assert r.status_code == 401


def _login_for_code(base, *, redirect_uri, extra=None, cookies=None):
    import json as json_mod

    data = {
        'client_id': provider.CLIENT_ID,
        'client_secret': provider.CLIENT_SECRET,
        'redirect_uri': redirect_uri,
        'response_type': 'code',
        'scope': 'openid profile offline_access',
        'state': 'st',
        'nonce': 'n1',
        'userinfo': json_mod.dumps({
            'sub': 'alice@example.com',
            'email': 'alice@example.com',
            'name': 'Alice Example',
            'groups': ['user'],
        }),
    }
    if extra:
        data.update(extra)
    return requests.post(
        f"{base}/authorize",
        data=data,
        allow_redirects=False,
        cookies=cookies or {},
    )


def test_prompt_none_not_logged_in_returns_login_required(running_server):
    base = running_server
    r = requests.get(
        f"{base}/authorize",
        params={
            'client_id': provider.CLIENT_ID,
            'redirect_uri': 'https://example.com/callback',
            'response_type': 'code',
            'scope': 'openid',
            'prompt': 'none',
            'state': 'xyz',
        },
        allow_redirects=False,
    )
    assert r.status_code == 302
    loc = r.headers['Location']
    assert 'error=login_required' in loc
    assert 'state=xyz' in loc
    assert 'code=' not in loc


def test_max_age_adds_auth_time_to_id_token(running_server):
    base = running_server
    redirect = 'https://example.com/callback'
    r = _login_for_code(base, redirect_uri=redirect, extra={'max_age': '10000'})
    assert r.status_code == 302
    code = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers['Location']).query)['code'][0]
    tok = requests.post(
        f"{base}/token",
        data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': redirect,
            'client_id': provider.CLIENT_ID,
            'client_secret': provider.CLIENT_SECRET,
        },
    )
    assert tok.status_code == 200
    assert tok.headers.get('Cache-Control') == 'no-store'
    body = tok.json()
    id_claims = jwt.decode(
        body['id_token'], provider.RSA_PUBLIC_KEY, algorithms=['RS256'],
        options={'verify_aud': False},
    )
    assert 'auth_time' in id_claims
    ui = requests.get(
        f"{base}/userinfo",
        headers={'Authorization': f"Bearer {body['access_token']}"},
    )
    assert ui.status_code == 200
    assert ui.json().get('name') == 'Alice Example'


def _restore_test_client_redirects():
    os.environ['CLIENT_REDIRECT_URIS'] = ','.join([
        'https://example.com/callback',
        'https://example.com/cb',
        'http://127.0.0.1:33418/done',
        provider.oauth_callback_uri(),
    ])
    provider.STATIC_CLIENTS = provider._load_static_clients()


def test_unregistered_redirect_uri_rejected(running_server, monkeypatch):
    monkeypatch.setenv('CLIENT_REDIRECT_URIS', 'https://example.com/callback')
    provider.STATIC_CLIENTS = provider._load_static_clients()
    try:
        base = running_server
        r = requests.get(
            f"{base}/authorize",
            params={
                'client_id': provider.CLIENT_ID,
                'redirect_uri': 'https://evil.example/callback',
                'response_type': 'code',
                'scope': 'openid',
            },
            allow_redirects=False,
        )
        assert r.status_code == 400
        assert 'text/html' in r.headers.get('Content-Type', '')
        assert 'Location' not in r.headers
        # Must not show the login form (OIDC: do not redirect; show an error page).
        assert 'name="username"' not in r.text
        assert 'authForm' not in r.text
    finally:
        monkeypatch.delenv('CLIENT_REDIRECT_URIS', raising=False)
        _restore_test_client_redirects()


def test_default_client_rejects_unregistered_redirect_uri(running_server, monkeypatch):
    """Empty CLIENT_REDIRECT_URIS must not mean any redirect for test-client."""
    monkeypatch.delenv('CLIENT_REDIRECT_URIS', raising=False)
    provider.STATIC_CLIENTS = provider._load_static_clients()
    try:
        r = requests.get(
            f"{running_server}/authorize",
            params={
                'client_id': provider.CLIENT_ID,
                'redirect_uri': 'https://evil.example/callback',
                'response_type': 'code',
                'scope': 'openid',
            },
            allow_redirects=False,
        )
        assert r.status_code == 400
        assert 'Location' not in r.headers
        assert 'https://evil.example/callback' not in r.headers.get('Location', '')
        assert 'authForm' not in r.text
        assert 'redirect_uri not registered for this client' in r.text

        demo = requests.get(
            f"{running_server}/authorize",
            params={
                'client_id': provider.CLIENT_ID,
                'redirect_uri': provider.oauth_callback_uri(),
                'response_type': 'code',
                'scope': 'openid',
            },
            allow_redirects=False,
        )
        assert demo.status_code == 200
        assert 'authForm' in demo.text
    finally:
        _restore_test_client_redirects()


def test_javascript_redirect_uri_rejected(running_server):
    r = requests.get(
        f"{running_server}/authorize",
        params={
            'client_id': provider.CLIENT_ID,
            'redirect_uri': 'javascript:alert(1)',
            'response_type': 'code',
            'scope': 'openid',
        },
        allow_redirects=False,
    )
    assert r.status_code == 400
    assert 'Location' not in r.headers
    loc = r.headers.get('Location', '')
    assert 'javascript:' not in loc.lower()
    assert 'invalid redirect_uri' in r.text
    assert 'authForm' not in r.text


def test_responses_include_content_security_policy(running_server):
    for path in ('/', '/health', '/.well-known/openid-configuration'):
        r = requests.get(f"{running_server}{path}")
        csp = r.headers.get('Content-Security-Policy', '')
        assert csp, f'missing CSP on {path}'
        assert "default-src 'self'" in csp
        assert "object-src 'none'" in csp
        assert "frame-ancestors 'none'" in csp

    authorize = requests.get(
        f"{running_server}/authorize",
        params={
            'client_id': provider.CLIENT_ID,
            'redirect_uri': 'https://example.com/callback',
            'response_type': 'code',
            'scope': 'openid',
        },
    )
    assert authorize.status_code == 200
    assert authorize.headers.get('Content-Security-Policy')


def test_unsigned_request_object_merges_params(running_server):
    base = running_server
    payload = {
        'client_id': provider.CLIENT_ID,
        'redirect_uri': 'https://example.com/callback',
        'response_type': 'code',
        'scope': 'openid',
        'state': 'from-request',
        'nonce': 'nonce-from-request',
    }
    request_jwt = jwt.encode(payload, key=None, algorithm='none')
    r = requests.get(
        f"{base}/authorize",
        params={
            'client_id': provider.CLIENT_ID,
            'response_type': 'code',
            'request': request_jwt,
        },
    )
    assert r.status_code == 200
    assert 'from-request' in r.text
    assert 'nonce-from-request' in r.text


def test_code_reuse_revokes_access_token(running_server):
    base = running_server
    redirect = 'https://example.com/callback'
    r = _login_for_code(base, redirect_uri=redirect)
    code = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers['Location']).query)['code'][0]
    tok = requests.post(
        f"{base}/token",
        data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': redirect,
            'client_id': provider.CLIENT_ID,
            'client_secret': provider.CLIENT_SECRET,
        },
    ).json()
    access = tok['access_token']
    assert requests.get(
        f"{base}/userinfo", headers={'Authorization': f'Bearer {access}'}
    ).status_code == 200
    reused = requests.post(
        f"{base}/token",
        data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': redirect,
            'client_id': provider.CLIENT_ID,
            'client_secret': provider.CLIENT_SECRET,
        },
    )
    assert reused.status_code == 400
    assert requests.get(
        f"{base}/userinfo", headers={'Authorization': f'Bearer {access}'}
    ).status_code == 401


def test_authorize_post_without_login_shows_form(running_server):
    base = running_server
    r = requests.post(
        f"{base}/authorize",
        data={
            'client_id': provider.CLIENT_ID,
            'redirect_uri': 'https://example.com/callback',
            'response_type': 'code',
            'scope': 'openid',
            'state': 's',
        },
    )
    assert r.status_code == 200
    assert 'Sign In' in r.text


def test_discovery_advertises_request_parameter(running_server):
    base = running_server
    doc = requests.get(f"{base}/.well-known/openid-configuration").json()
    assert doc.get('request_parameter_supported') is True


def test_request_object_redirect_uri_mismatch_rejected(running_server):
    base = running_server
    payload = {
        'client_id': provider.CLIENT_ID,
        'redirect_uri': 'https://example.com/callback',
        'response_type': 'code',
        'scope': 'openid',
        'state': 'from-request',
        'nonce': 'nonce-from-request',
    }
    request_jwt = jwt.encode(payload, key=None, algorithm='none')
    r = requests.get(
        f"{base}/authorize",
        params={
            'client_id': provider.CLIENT_ID,
            'response_type': 'code',
            'redirect_uri': 'https://example.com/callback_invalid',
            'request': request_jwt,
        },
    )
    assert r.status_code == 400
    assert 'mismatch' in r.text.lower() or 'error' in r.text.lower()
    assert 'name="username"' not in r.text
    assert 'authForm' not in r.text


def test_claims_essential_name_returned_in_userinfo(running_server):
    import json as json_mod

    base = running_server
    redirect = 'https://example.com/callback'
    claims = json_mod.dumps({'userinfo': {'name': {'essential': True}}})
    r = requests.post(
        f"{base}/authorize",
        data={
            'client_id': provider.CLIENT_ID,
            'redirect_uri': redirect,
            'response_type': 'code',
            'scope': 'openid',
            'state': 'st',
            'nonce': 'n1',
            'claims': claims,
            'username': 'claims-user',
        },
        allow_redirects=False,
    )
    assert r.status_code == 302
    code = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers['Location']).query)['code'][0]
    tok = requests.post(
        f"{base}/token",
        data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': redirect,
            'client_id': provider.CLIENT_ID,
            'client_secret': provider.CLIENT_SECRET,
        },
    ).json()
    ui = requests.get(
        f"{base}/userinfo",
        headers={'Authorization': f"Bearer {tok['access_token']}"},
    )
    assert ui.status_code == 200
    assert ui.json().get('name')


def test_authorize_rejects_crlf_redirect_uri_header_injection(running_server):
    """CRLF in redirect_uri must not split Location or reflect HTML/JS."""
    import socket
    from urllib.parse import urlparse

    base = running_server
    parsed = urlparse(base)
    payload = "\r\nContent-Type: text/html\r\n\r\n<script>alert(1)</script>"

    r = requests.get(
        f"{base}/authorize",
        params={'client_id': provider.CLIENT_ID, 'redirect_uri': payload},
        allow_redirects=False,
    )
    assert r.status_code == 400
    assert 'Location' not in r.headers
    assert '<script>alert(1)</script>' not in r.text
    assert 'invalid redirect_uri' in r.text

    r_form = requests.get(
        f"{base}/authorize",
        params={
            'client_id': provider.CLIENT_ID,
            'redirect_uri': payload,
            'response_type': 'code',
        },
        allow_redirects=False,
    )
    assert r_form.status_code == 400
    assert 'authForm' not in r_form.text

    query = (
        'client_id=test-client&redirect_uri='
        '%0D%0AContent-Type%3A+text%2Fhtml%0D%0A%0D%0A'
        '%3Cscript%3Ealert%281%29%3C%2Fscript%3E'
    )
    req = (
        f"GET /authorize?{query} HTTP/1.1\r\n"
        f"Host: {parsed.hostname}:{parsed.port}\r\n"
        "Connection: close\r\n"
        "\r\n"
    )
    sock = socket.create_connection((parsed.hostname, parsed.port), 5)
    try:
        sock.sendall(req.encode())
        raw = b''
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            raw += chunk
    finally:
        sock.close()
    header_blob, _, body = raw.partition(b'\r\n\r\n')
    assert b'HTTP/1.' in header_blob
    assert b'\r\nLocation:' not in header_blob
    assert b'Content-Type: text/html' in header_blob
    assert b'<script>alert(1)</script>' not in body
    assert b'invalid redirect_uri' in body


def test_register_rejects_crlf_redirect_uri(running_server, monkeypatch):
    monkeypatch.setenv('DCR_ALLOW_ANY_REDIRECT', 'true')
    provider.DCR_ALLOW_ANY_REDIRECT = True
    try:
        r = requests.post(
            f"{running_server}/register",
            json={
                'redirect_uris': ['https://example.com/cb\r\nX-Injected: 1'],
                'token_endpoint_auth_method': 'none',
            },
        )
        assert r.status_code == 400
        assert r.json().get('error') == 'invalid_redirect_uri'
    finally:
        monkeypatch.delenv('DCR_ALLOW_ANY_REDIRECT', raising=False)
        provider.DCR_ALLOW_ANY_REDIRECT = os.getenv(
            'DCR_ALLOW_ANY_REDIRECT', 'false'
        ).lower() in ('1', 'true', 'yes')

