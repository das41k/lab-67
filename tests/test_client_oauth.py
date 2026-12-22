import httpx
import pytest

import client.oauth as oauth
from tests.helpers import parse_hidden_inputs


def test_tkinter_client_oauth_flow(servers, monkeypatch):
    """Проверяет модуль клиента: PKCE, loopback callback, обмен кода, вызовы API."""
    monkeypatch.setattr(oauth, "AUTH_BASE_URL", servers.auth_url)
    monkeypatch.setattr(oauth, "RESOURCE_BASE_URL", servers.resource_url)
    monkeypatch.setattr(oauth, "REDIRECT_URI", "http://127.0.0.1:8765/callback")

    browser_errors: list[Exception] = []

    def fake_browser(url: str, new: int = 0) -> bool:
        """Имитация действий пользователя в браузере."""
        try:
            with httpx.Client(follow_redirects=False, timeout=15) as browser:
                page = browser.get(url)
                assert page.status_code == 200
                hidden = parse_hidden_inputs(page.text)
                assert "csrf_token" in hidden and "next" in hidden

                login = browser.post(
                    f"{servers.auth_url}/login",
                    data={
                        "username": "manager",
                        "password": "ManagerPass123!",
                        "csrf_token": hidden["csrf_token"],
                        "next": hidden["next"],
                    },
                )
                assert login.status_code == 303, login.text

                consent_page = browser.get(servers.auth_url + login.headers["location"])
                assert consent_page.status_code == 200
                assert 'action="/oauth2/consent"' in consent_page.text
                form = parse_hidden_inputs(consent_page.text)
                form["decision"] = "approve"
                approved = browser.post(f"{servers.auth_url}/oauth2/consent", data=form)
                assert approved.status_code == 302, approved.text

                callback_url = approved.headers["location"]
                assert callback_url.startswith("http://127.0.0.1:8765/callback?")
                callback = httpx.get(callback_url, timeout=10)
                assert callback.status_code == 200
                assert "Код авторизации получен" in callback.text
        except Exception as exc:  # noqa: BLE001
            browser_errors.append(exc)
        return True

    monkeypatch.setattr(oauth.webbrowser, "open", fake_browser)

    try:
        token_data = oauth.perform_login(
            scope="openid profile api.read", prompt_login=True, timeout=30
        )
    except oauth.OAuthError as exc:
        if browser_errors:
            raise browser_errors[0]
        if "занять" in str(exc):
            pytest.skip("Порт 8765 занят другим процессом")
        raise

    assert not browser_errors, browser_errors[0]
    assert "access_token" in token_data
    assert "id_token" in token_data
    assert token_data["token_type"] == "Bearer"

    claims = oauth.decode_jwt_claims_unverified(token_data["access_token"])
    assert claims["sub"] == "manager"
    assert claims["roles"] == ["MANAGER"]

    profile = oauth.api_request("GET", "/api/user/profile", token=token_data["access_token"])
    assert profile.status_code == 200
    assert profile.body["username"] == "manager"

    # Повреждённая подпись должна приводить к 401
    tampered = oauth.make_tampered_token(token_data["access_token"], "signature")
    rejected = oauth.api_request("GET", "/api/user/profile", token=tampered)
    assert rejected.status_code == 401

    # Подмена ролей без пересоздания подписи
    forged = oauth.make_tampered_token(token_data["access_token"], "roles")
    assert oauth.decode_jwt_claims_unverified(forged)["roles"] == ["ADMIN"]
    assert oauth.api_request("GET", "/api/user/profile", token=forged).status_code == 401

    # alg=none
    none_token = oauth.make_tampered_token(token_data["access_token"], "alg_none")
    assert oauth.api_request("GET", "/api/user/profile", token=none_token).status_code == 401

    # Запрос без токена
    assert oauth.api_request("GET", "/api/user/profile").status_code == 401
