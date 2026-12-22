"""OAuth 2.0 Authorization Code Flow with PKCE и HTTP-клиент для Tkinter-приложения."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer

AUTH_BASE_URL = os.getenv("AUTH_BASE_URL", "http://127.0.0.1:9000").rstrip("/")
RESOURCE_BASE_URL = os.getenv("RESOURCE_BASE_URL", "http://127.0.0.1:8081").rstrip("/")
CLIENT_ID = os.getenv("OAUTH_CLIENT_ID", "university-client")
REDIRECT_URI = os.getenv("OAUTH_REDIRECT_URI", "http://127.0.0.1:8765/callback")
DEFAULT_SCOPE = os.getenv("OAUTH_SCOPE", "openid profile api.read")


class OAuthError(Exception):
    """Ошибка прохождения OAuth-потока или обращения к серверу."""


# Исходящие запросы разрешены только по схемам http/https: urllib поддерживает
# file:// и произвольные схемы обработчиков, поэтому URL проверяется перед
# открытием (Bandit B310, Semgrep dynamic-urllib-use-detected, CWE-918).
ALLOWED_URL_SCHEMES = ("http", "https")
_opener = urllib.request.build_opener()


def validate_url_scheme(url: str) -> str:
    """Проверяет схему URL (http/https) и возвращает его; иначе OAuthError."""
    scheme = (urllib.parse.urlsplit(url).scheme or "").lower()
    if scheme not in ALLOWED_URL_SCHEMES:
        raise OAuthError(
            f"Недопустимая схема URL: {scheme or '(не указана)'}; "
            "разрешены только http и https"
        )
    return url


# ---------- PKCE и параметры запроса авторизации ----------

def generate_pkce() -> tuple[str, str]:
    """Генерирует code_verifier и S256 code_challenge."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def build_authorize_url(
    *,
    state: str,
    code_challenge: str,
    scope: str = DEFAULT_SCOPE,
    prompt_login: bool = True,
    nonce: str | None = None,
) -> str:
    params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": scope,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    if nonce:
        params["nonce"] = nonce
    if prompt_login:
        params["prompt"] = "login"
    return f"{AUTH_BASE_URL}/oauth2/authorize?{urllib.parse.urlencode(params)}"


# ---------- Локальный loopback callback-сервер (RFC 8252) ----------

class _CallbackHTTPServer(HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class _CallbackHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        owner: "OAuthCallbackServer" = self.server.owner  # type: ignore[attr-defined]
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != owner.callback_path:
            self._send_html(
                404,
                owner.render_page("Не найдено", "Неверный путь callback.", ok=False),
            )
            return

        query = urllib.parse.parse_qs(parsed.query)
        params = {key: values[0] for key, values in query.items() if values}
        if not owner.event.is_set():
            owner.result = params
            owner.event.set()

        if params.get("error"):
            title = "Ошибка авторизации"
            message = f"{params.get('error')}: {params.get('error_description', '')}"
            page = owner.render_page(title, message, ok=False)
        else:
            page = owner.render_page(
                "Вход выполнен",
                "Код авторизации получен. Эту вкладку можно закрыть и вернуться в Tkinter-клиент.",
                ok=True,
            )
        self._send_html(200, page)

    def _send_html(self, status: int, page: str) -> None:
        body = page.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):  # noqa: A002
        return


class OAuthCallbackServer:
    """Одноразовый HTTP-сервер на 127.0.0.1 для приёма authorization code."""

    def __init__(self, redirect_uri: str) -> None:
        parts = urllib.parse.urlsplit(redirect_uri)
        if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost"):
            raise OAuthError(
                "REDIRECT_URI для Tkinter-клиента должен быть loopback-адресом "
                "вида http://127.0.0.1:<порт>/callback"
            )
        self.host = parts.hostname or "127.0.0.1"
        self.port = parts.port or 80
        self.callback_path = parts.path or "/"
        self.event = threading.Event()
        self.result: dict[str, str] = {}
        self._server: _CallbackHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        try:
            self._server = _CallbackHTTPServer((self.host, self.port), _CallbackHandler)
        except OSError as exc:
            raise OAuthError(
                f"Не удалось занять {self.host}:{self.port} для callback-сервера. "
                "Возможно, порт уже используется другим приложением."
            ) from exc
        self._server.owner = self  # type: ignore[attr-defined]
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.2},
            daemon=True,
        )
        self._thread.start()

    def wait(self, timeout: float = 180.0) -> dict[str, str]:
        if not self.event.wait(timeout):
            raise OAuthError("Время ожидания входа через браузер истекло")
        return dict(self.result)

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None

    @staticmethod
    def render_page(title: str, message: str, *, ok: bool) -> str:
        color = "#16a34a" if ok else "#dc2626"
        safe_title = html.escape(title)
        safe_message = html.escape(message)
        return f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>{safe_title}</title>
<style>
body{{font-family:'Segoe UI',sans-serif;background:#0f172a;color:#e2e8f0;display:flex;
align-items:center;justify-content:center;min-height:100vh;margin:0}}
.box{{background:#fff;color:#1e293b;padding:32px 36px;border-radius:16px;max-width:520px;
box-shadow:0 20px 50px rgba(0,0,0,.35)}}
h1{{margin:0 0 10px;font-size:22px;color:{color}}}
p{{margin:0;line-height:1.5}}
</style></head><body><div class="box"><h1>{safe_title}</h1><p>{safe_message}</p></div></body></html>"""


# ---------- Обмен кода на токен ----------

def exchange_code_for_token(
    code: str,
    code_verifier: str,
    *,
    redirect_uri: str = REDIRECT_URI,
    client_id: str = CLIENT_ID,
) -> dict:
    body = urllib.parse.urlencode(
        {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        }
    ).encode("utf-8")
    token_url = validate_url_scheme(f"{AUTH_BASE_URL}/oauth2/token")
    request = urllib.request.Request(
        token_url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
    )
    try:
        with _opener.open(request, timeout=15) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            error = json.loads(raw)
            message = f"{error.get('error', 'error')}: {error.get('error_description', '')}"
        except ValueError:
            message = raw
        raise OAuthError(f"Token endpoint вернул HTTP {exc.code}: {message}") from exc
    except urllib.error.URLError as exc:
        raise OAuthError(f"Authorization Server недоступен: {exc.reason}") from exc

    if "access_token" not in payload:
        raise OAuthError("Token endpoint не вернул access_token")
    return payload


def perform_login(
    *,
    scope: str = DEFAULT_SCOPE,
    prompt_login: bool = True,
    timeout: float = 180.0,
    on_status=None,
) -> dict:
    """Полный Authorization Code Flow with PKCE: браузер -> callback -> токен."""
    verifier, challenge = generate_pkce()
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(16)

    callback = OAuthCallbackServer(REDIRECT_URI)
    callback.start()
    try:
        authorize_url = build_authorize_url(
            state=state,
            code_challenge=challenge,
            scope=scope,
            prompt_login=prompt_login,
            nonce=nonce,
        )
        if on_status:
            on_status(
                "Открыт браузер для входа на Authorization Server. "
                "Если окно не открылось автоматически, перейдите вручную по URL:\n"
                + authorize_url
            )
        opened = webbrowser.open(authorize_url, new=1)
        if not opened and on_status:
            on_status("Браузер не открылся автоматически — скопируйте URL выше в браузер.")

        params = callback.wait(timeout)
        if params.get("error"):
            raise OAuthError(
                f"Authorization Server вернул ошибку: {params.get('error')} — "
                f"{params.get('error_description', '')}"
            )
        if not hmac.compare_digest(params.get("state", ""), state):
            raise OAuthError("Параметр state не совпал: запрос авторизации мог быть подменён")
        code = params.get("code")
        if not code:
            raise OAuthError("Callback не содержит authorization code")

        token_data = exchange_code_for_token(code, verifier)
        if on_status:
            on_status("Код авторизации получен, PKCE проверен, Access Token выдан.")
        return token_data
    finally:
        callback.close()


# ---------- Декодирование JWT (только для отображения, без проверки подписи) ----------

def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _b64url_encode_json(value: dict) -> str:
    raw = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode_jwt_claims_unverified(token: str) -> dict:
    """Декодирует payload JWT для просмотра. НЕ проверяет подпись и срок действия."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Токен не является JWT (ожидается 3 части через точку)")
    payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Payload JWT не является JSON-объектом")
    return payload


def decode_jwt_header_unverified(token: str) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Токен не является JWT")
    return json.loads(_b64url_decode(parts[0]).decode("utf-8"))


def make_tampered_token(token: str, mode: str) -> str:
    """Создаёт намеренно повреждённый JWT для негативных тестов безопасности."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Токен не является JWT")
    header_b64, payload_b64, signature_b64 = parts

    if mode == "signature":
        if not signature_b64:
            raise ValueError("У токена отсутствует подпись")
        replacement = "A" if signature_b64[0] != "A" else "B"
        return f"{header_b64}.{payload_b64}.{replacement}{signature_b64[1:]}"

    header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
    payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))

    if mode == "roles":
        payload["roles"] = ["ADMIN"]
    elif mode == "expired":
        payload["iat"] = int(time.time()) - 7200
        payload["exp"] = int(time.time()) - 3600
    elif mode == "alg_none":
        header["alg"] = "none"
        header.pop("kid", None)
        return f"{_b64url_encode_json(header)}.{_b64url_encode_json(payload)}."
    else:
        raise ValueError(f"Неизвестный режим подделки токена: {mode}")

    return (
        f"{_b64url_encode_json(header)}."
        f"{_b64url_encode_json(payload)}."
        f"{signature_b64}"
    )


# ---------- HTTP-клиент Resource Server ----------

@dataclass(slots=True)
class ApiResponse:
    status_code: int
    body: object
    raw_text: str


def api_request(
    method: str,
    path: str,
    *,
    token: str | None = None,
    json_body: dict | None = None,
    timeout: float = 15.0,
) -> ApiResponse:
    """Запрос к Resource Server. Возвращает статус и тело даже для ответов 4xx/5xx."""
    url = validate_url_scheme(f"{RESOURCE_BASE_URL}{path}")
    headers = {"Accept": "application/json"}
    data = None
    if json_body is not None:
        data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"

    request = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    try:
        with _opener.open(request, timeout=timeout) as response:
            status_code = response.status
            raw_text = response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status_code = exc.code
        raw_text = exc.read().decode("utf-8", errors="replace")
    except urllib.error.URLError as exc:
        raise OAuthError(f"Resource Server недоступен: {exc.reason}") from exc

    body: object
    if raw_text:
        try:
            body = json.loads(raw_text)
        except ValueError:
            body = raw_text
    else:
        body = None
    return ApiResponse(status_code=status_code, body=body, raw_text=raw_text)


def format_response_body(body: object) -> str:
    if body is None:
        return "(пустое тело ответа)"
    if isinstance(body, (dict, list)):
        return json.dumps(body, ensure_ascii=False, indent=2)
    return str(body)
