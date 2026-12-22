"""Вспомогательные функции интеграционных тестов (PKCE, формы, токены)."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import secrets
import time
import uuid
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.serialization import pkcs12

CLIENT_ID = "university-client"
REDIRECT_URI = "https://oauth.pstmn.io/v1/callback"
DEFAULT_SCOPE = "openid profile api.read"
PASSWORDS = {
    "admin": "AdminPass123!",
    "manager": "ManagerPass123!",
    "user": "UserPass123!",
}

_INPUT_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return verifier, challenge


def parse_hidden_inputs(html_text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for tag in _INPUT_RE.findall(html_text):
        if 'type="hidden"' not in tag.lower():
            continue
        name_match = re.search(r'name="([^"]*)"', tag)
        value_match = re.search(r'value="([^"]*)"', tag)
        if name_match:
            name = html.unescape(name_match.group(1))
            result[name] = html.unescape(value_match.group(1)) if value_match else ""
    return result


def build_authorize_params(
    *,
    scope: str = DEFAULT_SCOPE,
    prompt: str | None = "login",
    nonce: str | None = "test-nonce",
    state: str | None = None,
    code_challenge: str | None = None,
    **overrides,
) -> tuple[dict[str, str], str]:
    verifier, generated_challenge = pkce_pair()
    params: dict[str, str] = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": scope,
        "state": state or secrets.token_urlsafe(16),
        "code_challenge": code_challenge or generated_challenge,
        "code_challenge_method": "S256",
    }
    if nonce:
        params["nonce"] = nonce
    if prompt:
        params["prompt"] = prompt
    params.update({key: value for key, value in overrides.items() if value is not None})
    return params, verifier


def authorize_through_browser(
    client: httpx.Client,
    auth_url: str,
    params: dict[str, str],
    username: str,
    password: str,
    *,
    decision: str = "approve",
) -> httpx.Response:
    """Проходит GET /oauth2/authorize -> форма входа -> форма согласия."""
    response = client.get(f"{auth_url}/oauth2/authorize", params=params)

    if response.status_code == 200 and 'action="/login"' in response.text:
        hidden = parse_hidden_inputs(response.text)
        response = client.post(
            f"{auth_url}/login",
            data={
                "username": username,
                "password": password,
                "csrf_token": hidden["csrf_token"],
                "next": hidden["next"],
            },
        )
        if response.status_code != 303:
            return response
        location = response.headers["location"]
        next_url = location if location.startswith("http") else auth_url + location
        response = client.get(next_url)

    if response.status_code == 200 and 'action="/oauth2/consent"' in response.text:
        form = parse_hidden_inputs(response.text)
        form["decision"] = decision
        response = client.post(f"{auth_url}/oauth2/consent", data=form)

    return response


def issue_token(
    servers,
    username: str,
    *,
    scope: str = DEFAULT_SCOPE,
    password: str | None = None,
    extra_authorize: dict[str, str] | None = None,
    nonce: str = "test-nonce",
) -> dict:
    """Полный Authorization Code Flow with PKCE с логином и согласием пользователя."""
    params, verifier = build_authorize_params(scope=scope, nonce=nonce)
    if extra_authorize:
        params.update(extra_authorize)

    with httpx.Client(follow_redirects=False, timeout=15) as client:
        response = authorize_through_browser(
            client,
            servers.auth_url,
            params,
            username,
            password or PASSWORDS[username],
        )
        assert response.status_code == 302, f"Ожидался redirect с code: {response.status_code} {response.text[:300]}"
        location = response.headers["location"]
        query = parse_qs(urlsplit(location).query)
        assert query["state"][0] == params["state"]
        code = query["code"][0]

        token_response = client.post(
            f"{servers.auth_url}/oauth2/token",
            data={
                "grant_type": "authorization_code",
                "client_id": CLIENT_ID,
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": verifier,
            },
        )
        assert token_response.status_code == 200, token_response.text
        return token_response.json()


def auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def load_signing_key(servers):
    data = servers.keystore_path.read_bytes()
    key, _, _ = pkcs12.load_key_and_certificates(
        data, servers.keystore_password.encode("utf-8")
    )
    return key


def make_claims(servers, username: str = "user", *, roles=None, scope: str = DEFAULT_SCOPE, **overrides) -> dict:
    now = int(time.time())
    claims = {
        "iss": servers.auth_url,
        "sub": username,
        "aud": servers.audience,
        "client_id": CLIENT_ID,
        "scope": scope,
        "roles": roles if roles is not None else ["USER"],
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": now + 600,
    }
    claims.update(overrides)
    return claims


def sign_token(servers, claims: dict, *, key=None, kid: str | None = None) -> str:
    return jwt.encode(
        claims,
        key or load_signing_key(servers),
        algorithm="RS256",
        headers={"kid": kid or servers.key_id, "typ": "at+jwt"},
    )


def decode_payload_unverified(token: str) -> dict:
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
