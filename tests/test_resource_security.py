import base64
import json
import time
import uuid

import httpx
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.helpers import (
    DEFAULT_SCOPE,
    auth_headers,
    decode_payload_unverified,
    issue_token,
    load_signing_key,
    make_claims,
    sign_token,
)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_json(value: dict) -> str:
    return _b64url(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def test_public_endpoints_and_missing_token(servers):
    info = httpx.get(f"{servers.resource_url}/api/public/info", timeout=10)
    assert info.status_code == 200
    assert info.json()["message"] == "Public API is available"
    assert "/api/orders" in info.json()["endpoints"].values()

    catalog = httpx.get(f"{servers.resource_url}/api/public/catalog", timeout=10)
    assert catalog.status_code == 200
    assert isinstance(catalog.json(), list) and len(catalog.json()) >= 3

    health = httpx.get(f"{servers.resource_url}/health", timeout=10)
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    protected = [
        "/api/user/profile",
        "/api/products",
        "/api/orders",
        "/api/manager/reports",
        "/api/admin/users",
    ]
    for path in protected:
        response = httpx.get(servers.resource_url + path, timeout=10)
        assert response.status_code == 401, path
        assert response.headers["www-authenticate"].lower().startswith("bearer")

    malformed_headers = [
        {"Authorization": "Bearer"},
        {"Authorization": "Basic dXNlcjpwYXNz"},
        {"Authorization": "Bearer not-a-jwt"},
        {"Authorization": "Bearer a.b.c"},
    ]
    for headers in malformed_headers:
        response = httpx.get(
            f"{servers.resource_url}/api/user/profile", headers=headers, timeout=10
        )
        assert response.status_code == 401, headers


def test_role_access_matrix(servers, token_factory):
    headers_by_role = {
        role: auth_headers(token_factory(role)["access_token"])
        for role in ("user", "manager", "admin")
    }
    base = servers.resource_url

    # profile — любой аутентифицированный пользователь
    for role, headers in headers_by_role.items():
        response = httpx.get(f"{base}/api/user/profile", headers=headers, timeout=10)
        assert response.status_code == 200, role
        body = response.json()
        assert body["username"] == role
        assert body["token"]["roles"] == [role.upper()]
        assert "ROLE_" + role.upper() in body["authorities"]
        assert "SCOPE_api.read" in body["authorities"]

    # /api/manager/reports — только ADMIN и MANAGER
    assert httpx.get(f"{base}/api/manager/reports", headers=headers_by_role["user"]).status_code == 403
    assert httpx.get(f"{base}/api/manager/reports", headers=headers_by_role["manager"]).status_code == 200
    assert httpx.get(f"{base}/api/manager/reports", headers=headers_by_role["admin"]).status_code == 200

    # /api/admin/users — только ADMIN
    assert httpx.get(f"{base}/api/admin/users", headers=headers_by_role["user"]).status_code == 403
    assert httpx.get(f"{base}/api/admin/users", headers=headers_by_role["manager"]).status_code == 403
    admin_users = httpx.get(f"{base}/api/admin/users", headers=headers_by_role["admin"])
    assert admin_users.status_code == 200
    assert {item["username"] for item in admin_users.json()} >= {"admin", "manager", "user"}

    # Создание товара — MANAGER и ADMIN; USER получает 403
    product_ids = []
    user_attempt = httpx.post(
        f"{base}/api/products",
        headers=headers_by_role["user"],
        json={"name": f"User product {uuid.uuid4()}", "price": "100.00", "stock": 1},
        timeout=10,
    )
    assert user_attempt.status_code == 403

    for role in ("manager", "admin"):
        created = httpx.post(
            f"{base}/api/products",
            headers=headers_by_role[role],
            json={
                "name": f"Role test {role} {uuid.uuid4()}",
                "description": "created in role matrix test",
                "price": "123.45",
                "stock": 3,
            },
            timeout=10,
        )
        assert created.status_code == 201, created.text
        product_ids.append(created.json()["id"])

    # USER не может удалять товары, MANAGER/ADMIN могут
    assert httpx.delete(
        f"{base}/api/products/{product_ids[0]}", headers=headers_by_role["user"]
    ).status_code == 403
    for product_id in product_ids:
        deleted = httpx.delete(
            f"{base}/api/products/{product_id}", headers=headers_by_role["admin"]
        )
        assert deleted.status_code == 204


def test_required_scope_api_read(servers):
    without_scope = issue_token(servers, "user", scope="openid profile")["access_token"]
    response = httpx.get(
        f"{servers.resource_url}/api/user/profile",
        headers=auth_headers(without_scope),
        timeout=10,
    )
    assert response.status_code == 403
    assert "insufficient_scope" in response.headers["www-authenticate"]
    assert "api.read" in response.headers["www-authenticate"]

    only_api_scope = issue_token(servers, "user", scope="api.read")
    assert "id_token" not in only_api_scope
    profile = httpx.get(
        f"{servers.resource_url}/api/user/profile",
        headers=auth_headers(only_api_scope["access_token"]),
        timeout=10,
    )
    assert profile.status_code == 200
    assert profile.json()["token"]["scope"] == ["api.read"]

    # Незащищённый endpoint по-прежнему доступен без токена
    assert httpx.get(f"{servers.resource_url}/api/public/info", timeout=10).status_code == 200


def test_tampered_jwt_is_rejected(servers, token_factory):
    tokens = token_factory("user")
    valid_token = tokens["access_token"]
    header_b64, payload_b64, signature_b64 = valid_token.split(".")
    profile_url = f"{servers.resource_url}/api/user/profile"
    admin_url = f"{servers.resource_url}/api/admin/users"

    # 1. Изменён один символ подписи
    replacement = "A" if signature_b64[0] != "A" else "B"
    bad_signature = f"{header_b64}.{payload_b64}.{replacement}{signature_b64[1:]}"
    response = httpx.get(profile_url, headers=auth_headers(bad_signature), timeout=10)
    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["www-authenticate"]

    # 2. Подделка claim roles без пересоздания подписи
    payload = decode_payload_unverified(valid_token)
    payload["roles"] = ["ADMIN"]
    forged_roles = f"{header_b64}.{_b64url_json(payload)}.{signature_b64}"
    assert httpx.get(profile_url, headers=auth_headers(forged_roles), timeout=10).status_code == 401
    assert httpx.get(admin_url, headers=auth_headers(forged_roles), timeout=10).status_code == 401
    # Убеждаемся, что в декодированном теле действительно ADMIN, но подпись недействительна
    assert decode_payload_unverified(forged_roles)["roles"] == ["ADMIN"]

    # 3. Изменён claim exp без пересоздания подписи
    payload = decode_payload_unverified(valid_token)
    payload["exp"] = int(time.time()) - 100
    forged_exp = f"{header_b64}.{_b64url_json(payload)}.{signature_b64}"
    assert httpx.get(profile_url, headers=auth_headers(forged_exp), timeout=10).status_code == 401

    # 4. alg=none
    header = {"alg": "none", "typ": "JWT", "kid": servers.key_id}
    payload = decode_payload_unverified(valid_token)
    alg_none = f"{_b64url_json(header)}.{_b64url_json(payload)}."
    response = httpx.get(profile_url, headers=auth_headers(alg_none), timeout=10)
    assert response.status_code == 401

    # 5. ID Token не принимается Resource Server как Access Token (audience = client_id)
    id_token = tokens["id_token"]
    assert httpx.get(profile_url, headers=auth_headers(id_token), timeout=10).status_code == 401


def test_expired_wrong_issuer_audience_and_key_are_rejected(servers, token_factory):
    profile_url = f"{servers.resource_url}/api/user/profile"
    correct_key = load_signing_key(servers)

    # Базовая проверка: валидный токен, подписанный тем же ключом, принимается
    valid_custom = sign_token(servers, make_claims(servers, "user"))
    assert httpx.get(profile_url, headers=auth_headers(valid_custom), timeout=10).status_code == 200

    now = int(time.time())
    expired = make_claims(servers, "user", iat=now - 3600, exp=now - 1800)
    response = httpx.get(
        profile_url, headers=auth_headers(sign_token(servers, expired)), timeout=10
    )
    assert response.status_code == 401
    assert 'error="token_expired"' in response.headers["www-authenticate"]

    wrong_issuer = make_claims(servers, "user", iss="http://127.0.0.1:1")
    response = httpx.get(
        profile_url,
        headers=auth_headers(sign_token(servers, wrong_issuer, key=correct_key)),
        timeout=10,
    )
    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["www-authenticate"]

    wrong_audience = make_claims(servers, "user", aud="another-service")
    response = httpx.get(
        profile_url,
        headers=auth_headers(sign_token(servers, wrong_audience, key=correct_key)),
        timeout=10,
    )
    assert response.status_code == 401

    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    wrong_key_token = sign_token(servers, make_claims(servers, "user"), key=other_key)
    response = httpx.get(
        profile_url, headers=auth_headers(wrong_key_token), timeout=10
    )
    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["www-authenticate"]

    # Отсутствует обязательный claim jti
    missing_jti = make_claims(servers, "user")
    missing_jti.pop("jti")
    response = httpx.get(
        profile_url, headers=auth_headers(sign_token(servers, missing_jti)), timeout=10
    )
    assert response.status_code == 401

    # Неизвестный kid при валидной подписи не принимается (ключ не найден в JWKS)
    unknown_kid = sign_token(servers, make_claims(servers, "user"), kid="unknown-key-id")
    assert httpx.get(profile_url, headers=auth_headers(unknown_kid), timeout=10).status_code == 401


def test_blocked_user_is_denied_until_unblocked(servers, token_factory):
    admin_headers = auth_headers(token_factory("admin")["access_token"])
    user_headers = auth_headers(token_factory("user")["access_token"])
    base = servers.resource_url
    status_url = f"{base}/api/admin/users/user/status"

    try:
        blocked = httpx.patch(
            status_url, headers=admin_headers, json={"is_active": False}, timeout=10
        )
        assert blocked.status_code == 200
        assert blocked.json()["is_active"] is False

        denied = httpx.get(f"{base}/api/user/profile", headers=user_headers, timeout=10)
        assert denied.status_code == 403
        assert "заблокирована" in denied.json()["detail"]
        assert httpx.get(f"{base}/api/orders", headers=user_headers, timeout=10).status_code == 403

        # Остальные пользователи и администратор продолжают работать
        assert httpx.get(f"{base}/api/admin/users", headers=admin_headers, timeout=10).status_code == 200

        # Администратор не может заблокировать сам себя
        self_block = httpx.patch(
            f"{base}/api/admin/users/admin/status",
            headers=admin_headers,
            json={"is_active": False},
            timeout=10,
        )
        assert self_block.status_code == 400

        unknown = httpx.patch(
            f"{base}/api/admin/users/no-such-user/status",
            headers=admin_headers,
            json={"is_active": False},
            timeout=10,
        )
        assert unknown.status_code == 404
    finally:
        unblocked = httpx.patch(
            status_url, headers=admin_headers, json={"is_active": True}, timeout=10
        )
    assert unblocked.status_code == 200
    assert httpx.get(f"{base}/api/user/profile", headers=user_headers, timeout=10).status_code == 200


def test_manager_cannot_manage_users(servers, token_factory):
    manager_headers = auth_headers(token_factory("manager")["access_token"])
    response = httpx.patch(
        f"{servers.resource_url}/api/admin/users/user/status",
        headers=manager_headers,
        json={"is_active": False},
        timeout=10,
    )
    assert response.status_code == 403
