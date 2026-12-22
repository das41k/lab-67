import base64
import hashlib
import json
import secrets
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest

from tests.helpers import (
    CLIENT_ID,
    DEFAULT_SCOPE,
    PASSWORDS,
    REDIRECT_URI,
    authorize_through_browser,
    build_authorize_params,
    decode_payload_unverified,
    issue_token,
    parse_hidden_inputs,
)


def _query(location: str) -> dict[str, list[str]]:
    return parse_qs(urlsplit(location).query)


def _obtain_code(servers, params: dict[str, str], verifier: str, username: str = "user"):
    with httpx.Client(follow_redirects=False, timeout=15) as client:
        response = authorize_through_browser(
            client, servers.auth_url, params, username, PASSWORDS[username]
        )
        assert response.status_code == 302, response.text[:300]
        query = _query(response.headers["location"])
        assert query["state"][0] == params["state"]
        return query["code"][0], verifier


def test_health_and_discovery(servers):
    health = httpx.get(f"{servers.auth_url}/health", timeout=5)
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    metadata = httpx.get(
        f"{servers.auth_url}/.well-known/oauth-authorization-server", timeout=5
    ).json()
    assert metadata["issuer"] == servers.auth_url
    assert metadata["authorization_endpoint"] == f"{servers.auth_url}/oauth2/authorize"
    assert metadata["token_endpoint"] == f"{servers.auth_url}/oauth2/token"
    assert metadata["jwks_uri"] == f"{servers.auth_url}/oauth2/jwks"
    assert metadata["response_types_supported"] == ["code"]
    assert metadata["grant_types_supported"] == ["authorization_code"]
    assert metadata["token_endpoint_auth_methods_supported"] == ["none"]
    assert metadata["code_challenge_methods_supported"] == ["S256"]
    assert set(metadata["scopes_supported"]) == {"openid", "profile", "api.read"}

    oidc = httpx.get(
        f"{servers.auth_url}/.well-known/openid-configuration", timeout=5
    ).json()
    assert oidc["userinfo_endpoint"] == f"{servers.auth_url}/userinfo"
    assert oidc["subject_types_supported"] == ["public"]
    assert oidc["id_token_signing_alg_values_supported"] == ["RS256"]
    assert "roles" in oidc["claims_supported"]
    assert oidc["jwks_uri"] == metadata["jwks_uri"]


def test_jwks_contains_only_public_key(servers):
    first = httpx.get(f"{servers.auth_url}/oauth2/jwks", timeout=5).json()
    second = httpx.get(f"{servers.auth_url}/oauth2/jwks", timeout=5).json()
    assert len(first["keys"]) == 1
    key = first["keys"][0]
    assert key["kty"] == "RSA"
    assert key["use"] == "sig"
    assert key["alg"] == "RS256"
    assert key["kid"] == servers.key_id
    assert key["n"] and key["e"]
    for private_field in ("d", "p", "q", "dp", "dq", "qi"):
        assert private_field not in key
    # Ключ сохраняется между запросами (PKCS#12), а не генерируется заново
    assert key["n"] == second["keys"][0]["n"]


def test_authorization_code_flow_with_pkce(servers):
    tokens = issue_token(servers, "user")
    assert tokens["token_type"] == "Bearer"
    assert tokens["expires_in"] == 600
    assert set(tokens["scope"].split()) == {"openid", "profile", "api.read"}
    assert "id_token" in tokens

    access_token = tokens["access_token"]
    header = jwt.get_unverified_header(access_token)
    assert header["alg"] == "RS256"
    assert header["kid"] == servers.key_id
    assert header["typ"] == "at+jwt"

    claims = decode_payload_unverified(access_token)
    assert claims["iss"] == servers.auth_url
    assert claims["sub"] == "user"
    assert claims["aud"] == "resource-server"
    assert claims["client_id"] == CLIENT_ID
    assert claims["roles"] == ["USER"]
    assert set(claims["scope"].split()) == {"openid", "profile", "api.read"}
    assert claims["exp"] - claims["iat"] == 600
    assert claims["jti"]

    id_claims = decode_payload_unverified(tokens["id_token"])
    assert id_claims["aud"] == CLIENT_ID
    assert id_claims["sub"] == "user"
    assert id_claims["nonce"] == "test-nonce"
    assert id_claims["preferred_username"] == "user"
    assert id_claims["roles"] == ["USER"]

    # Независимая проверка подписи по открытому ключу из JWKS
    jwks = httpx.get(f"{servers.auth_url}/oauth2/jwks", timeout=5).json()
    public_key = jwt.PyJWK(jwks["keys"][0], algorithm="RS256").key
    verified = jwt.decode(
        access_token,
        public_key,
        algorithms=["RS256"],
        issuer=servers.auth_url,
        audience="resource-server",
    )
    assert verified["sub"] == "user"
    assert verified["roles"] == ["USER"]


def test_access_token_contains_actual_role_claims(servers, token_factory):
    expected = {"admin": ["ADMIN"], "manager": ["MANAGER"], "user": ["USER"]}
    for username, roles in expected.items():
        tokens = token_factory(username, "api.read")
        claims = decode_payload_unverified(tokens["access_token"])
        assert claims["roles"] == roles
        assert claims["sub"] == username


def test_authorize_requires_pkce_and_valid_parameters(servers):
    def get(params):
        return httpx.get(
            f"{servers.auth_url}/oauth2/authorize",
            params=params,
            follow_redirects=False,
            timeout=10,
        )

    params, _ = build_authorize_params(prompt=None)
    params.pop("code_challenge")
    response = get(params)
    assert response.status_code == 302
    query = _query(response.headers["location"])
    assert query["error"] == ["invalid_request"]
    assert query["state"] == [params["state"]]

    params, _ = build_authorize_params(prompt=None)
    params["code_challenge_method"] = "plain"
    response = get(params)
    assert response.status_code == 302
    assert _query(response.headers["location"])["error"] == ["invalid_request"]

    # Неверный client_id и незарегистрированный redirect_uri: без redirect на callback
    params, _ = build_authorize_params(prompt=None)
    params["client_id"] = "unknown-client"
    response = get(params)
    assert response.status_code == 400
    assert "text/html" in response.headers["content-type"]
    assert "invalid_client" in response.text

    params, _ = build_authorize_params(prompt=None)
    params["redirect_uri"] = "https://evil.example/callback"
    response = get(params)
    assert response.status_code == 400
    assert "invalid_request" in response.text

    params, _ = build_authorize_params(prompt=None)
    params["response_type"] = "token"
    response = get(params)
    assert response.status_code == 302
    assert _query(response.headers["location"])["error"] == ["unsupported_response_type"]

    params, _ = build_authorize_params(scope="openid admin.write", prompt=None)
    response = get(params)
    assert response.status_code == 302
    assert _query(response.headers["location"])["error"] == ["invalid_scope"]


def test_authorize_prompt_none_for_anonymous_user(servers):
    params, _ = build_authorize_params(prompt="none")
    response = httpx.get(
        f"{servers.auth_url}/oauth2/authorize",
        params=params,
        follow_redirects=False,
        timeout=10,
    )
    assert response.status_code == 302
    query = _query(response.headers["location"])
    assert query["error"] == ["login_required"]
    assert query["state"] == [params["state"]]


def test_consent_denied_returns_access_denied(servers):
    params, verifier = build_authorize_params(scope=DEFAULT_SCOPE)
    with httpx.Client(follow_redirects=False, timeout=15) as client:
        response = authorize_through_browser(
            client,
            servers.auth_url,
            params,
            "user",
            PASSWORDS["user"],
            decision="deny",
        )
        assert response.status_code == 302
        location = response.headers["location"]
        assert location.startswith(REDIRECT_URI)
        query = _query(location)
        assert query["error"] == ["access_denied"]
        assert query["state"] == [params["state"]]
        assert "code" not in query


def test_code_is_single_use_and_pkce_is_verified(servers):
    params, verifier = build_authorize_params(scope=DEFAULT_SCOPE)
    code, _ = _obtain_code(servers, params, verifier)
    token_data = {
        "grant_type": "authorization_code",
        "client_id": CLIENT_ID,
        "code": code,
        "redirect_uri": REDIRECT_URI,
    }

    with httpx.Client(timeout=10) as client:
        # Неверный code_verifier: отказ
        bad = client.post(
            f"{servers.auth_url}/oauth2/token",
            data={**token_data, "code_verifier": "x" * 50},
        )
        assert bad.status_code == 400
        assert bad.json()["error"] == "invalid_grant"
        assert "PKCE" in bad.json()["error_description"]

        # Слишком короткий code_verifier: отказ
        short = client.post(
            f"{servers.auth_url}/oauth2/token",
            data={**token_data, "code_verifier": "short"},
        )
        assert short.status_code == 400
        assert short.json()["error"] == "invalid_grant"

        # Корректный code_verifier: успех
        good = client.post(
            f"{servers.auth_url}/oauth2/token",
            data={**token_data, "code_verifier": verifier},
        )
        assert good.status_code == 200
        assert "access_token" in good.json()
        assert good.headers["cache-control"] == "no-store"
        assert good.headers["pragma"] == "no-cache"

        # Повторное использование кода: отказ
        reused = client.post(
            f"{servers.auth_url}/oauth2/token",
            data={**token_data, "code_verifier": verifier},
        )
        assert reused.status_code == 400
        assert reused.json()["error"] == "invalid_grant"
        assert "already been used" in reused.json()["error_description"]


def test_token_endpoint_validates_client_grant_and_redirect_uri(servers):
    with httpx.Client(timeout=10) as client:
        url = f"{servers.auth_url}/oauth2/token"

        missing_client = client.post(url, data={"grant_type": "authorization_code"})
        assert missing_client.status_code == 400
        assert missing_client.json()["error"] == "invalid_client"

        wrong_client = client.post(
            url, data={"grant_type": "authorization_code", "client_id": "other-client"}
        )
        assert wrong_client.status_code == 400
        assert wrong_client.json()["error"] == "invalid_client"

        wrong_grant = client.post(
            url,
            data={
                "grant_type": "client_credentials",
                "client_id": CLIENT_ID,
                "code": "x",
                "redirect_uri": REDIRECT_URI,
                "code_verifier": "x" * 50,
            },
        )
        assert wrong_grant.status_code == 400
        assert wrong_grant.json()["error"] == "unsupported_grant_type"

        missing_params = client.post(
            url, data={"grant_type": "authorization_code", "client_id": CLIENT_ID}
        )
        assert missing_params.status_code == 400
        assert missing_params.json()["error"] == "invalid_request"

        unknown_code = client.post(
            url,
            data={
                "grant_type": "authorization_code",
                "client_id": CLIENT_ID,
                "code": "unknown-code",
                "redirect_uri": REDIRECT_URI,
                "code_verifier": "x" * 50,
            },
        )
        assert unknown_code.status_code == 400
        assert unknown_code.json()["error"] == "invalid_grant"

    # redirect_uri при обмене кода должен совпадать с выданным
    params, verifier = build_authorize_params(scope=DEFAULT_SCOPE)
    code, _ = _obtain_code(servers, params, verifier)
    with httpx.Client(timeout=10) as client:
        mismatch = client.post(
            f"{servers.auth_url}/oauth2/token",
            data={
                "grant_type": "authorization_code",
                "client_id": CLIENT_ID,
                "code": code,
                "redirect_uri": "http://127.0.0.1:8765/callback",
                "code_verifier": verifier,
            },
        )
        assert mismatch.status_code == 400
        assert mismatch.json()["error"] == "invalid_grant"


def test_login_form_validation_csrf_and_safe_next(servers):
    with httpx.Client(follow_redirects=False, timeout=10) as client:
        page = client.get(f"{servers.auth_url}/login", params={"next": "https://evil.example/"})
        assert page.status_code == 200
        hidden = parse_hidden_inputs(page.text)
        assert hidden["next"] == "/"  # защита от open redirect

        # Запрос без CSRF-токена отклоняется
        no_csrf = client.post(
            f"{servers.auth_url}/login",
            data={"username": "user", "password": PASSWORDS["user"], "next": "/"},
        )
        assert no_csrf.status_code == 400

        page = client.get(f"{servers.auth_url}/login", params={"next": "/"})
        hidden = parse_hidden_inputs(page.text)
        bad_password = client.post(
            f"{servers.auth_url}/login",
            data={
                "username": "user",
                "password": "WrongPassword!",
                "csrf_token": hidden["csrf_token"],
                "next": hidden["next"],
            },
        )
        assert bad_password.status_code == 401
        assert "Неверный логин или пароль" in bad_password.text

        page = client.get(f"{servers.auth_url}/login", params={"next": "/"})
        hidden = parse_hidden_inputs(page.text)
        unknown_user = client.post(
            f"{servers.auth_url}/login",
            data={
                "username": "nobody",
                "password": "Whatever123!",
                "csrf_token": hidden["csrf_token"],
                "next": hidden["next"],
            },
        )
        assert unknown_user.status_code == 401

        page = client.get(f"{servers.auth_url}/login", params={"next": "/"})
        hidden = parse_hidden_inputs(page.text)
        success = client.post(
            f"{servers.auth_url}/login",
            data={
                "username": "user",
                "password": PASSWORDS["user"],
                "csrf_token": hidden["csrf_token"],
                "next": hidden["next"],
            },
        )
        assert success.status_code == 303
        assert success.headers["location"] == "/"
        assert "auth_session" in client.cookies

        index = client.get(f"{servers.auth_url}/")
        assert index.status_code == 200
        assert "user" in index.text

        client.get(f"{servers.auth_url}/logout")
        client.cookies.clear()
        page_after_logout = client.get(f"{servers.auth_url}/")
        assert "не аутентифицированы" in page_after_logout.text


def test_consent_form_requires_csrf(servers):
    params, _ = build_authorize_params(scope=DEFAULT_SCOPE)
    with httpx.Client(follow_redirects=False, timeout=15) as client:
        page = client.get(f"{servers.auth_url}/oauth2/authorize", params=params)
        hidden = parse_hidden_inputs(page.text)
        login = client.post(
            f"{servers.auth_url}/login",
            data={
                "username": "user",
                "password": PASSWORDS["user"],
                "csrf_token": hidden["csrf_token"],
                "next": hidden["next"],
            },
        )
        assert login.status_code == 303
        consent_page = client.get(servers.auth_url + login.headers["location"])
        assert consent_page.status_code == 200
        form = parse_hidden_inputs(consent_page.text)
        form["csrf_token"] = "invalid-token"
        form["decision"] = "approve"
        response = client.post(f"{servers.auth_url}/oauth2/consent", data=form)
        assert response.status_code == 400
        assert "CSRF" in response.text


def test_userinfo_endpoint(servers, token_factory):
    with_openid = token_factory("user")["access_token"]
    response = httpx.get(
        f"{servers.auth_url}/userinfo",
        headers={"Authorization": f"Bearer {with_openid}"},
        timeout=10,
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sub"] == "user"
    assert body["preferred_username"] == "user"
    assert body["roles"] == ["USER"]
    assert body["email"] == "user@university.local"

    without_openid = token_factory("user", "profile api.read")["access_token"]
    response = httpx.get(
        f"{servers.auth_url}/userinfo",
        headers={"Authorization": f"Bearer {without_openid}"},
        timeout=10,
    )
    assert response.status_code == 403
    assert "insufficient_scope" in response.headers["www-authenticate"]

    assert httpx.get(f"{servers.auth_url}/userinfo", timeout=10).status_code == 401
    invalid = httpx.get(
        f"{servers.auth_url}/userinfo",
        headers={"Authorization": "Bearer not-a-jwt"},
        timeout=10,
    )
    assert invalid.status_code == 401

    # ID Token не должен приниматься как Access Token (другая audience)
    tokens = token_factory("user")
    id_token = tokens["id_token"]
    response = httpx.get(
        f"{servers.auth_url}/userinfo",
        headers={"Authorization": f"Bearer {id_token}"},
        timeout=10,
    )
    assert response.status_code == 401
