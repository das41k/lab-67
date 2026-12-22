"""PoC после исправления: проверка, что подделка сессии Authorization Server больше невозможна.

Проверяется три сценария:
  A. Запуск с пустым AUTH_SESSION_SECRET  -> сервер не стартует (fail-fast, CWE-798/1188 устранена).
  B. Cookie, подписанная секретом из исходного кода (старым значением по умолчанию),
     отклоняется: код авторизации не выдаётся.
  C. Контроль: cookie, подписанная текущим корректным секретом, принимается —
     отказ в сценарии B обусловлен именно неизвестным злоумышленнику секретом.

Запуск из корня проекта:  python sast/poc_session_forgery_after.py
Код возврата: 0 — все проверки пройдены (уязвимость устранена); 1 — иначе.
База данных и хранилище ключей создаются во временном каталоге и не затрагивают файлы проекта.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import itsdangerous

ROOT_DIR = Path(__file__).resolve().parents[1]
OLD_SECRET_FROM_SOURCE = "dev-only-session-secret-change-me-in-env-file-0123456789abcdef"
SESSION_COOKIE = "auth_session"
CLIENT_ID = "university-client"
REDIRECT_URI = "https://oauth.pstmn.io/v1/callback"
SCOPES = "openid profile api.read"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _launch(env_overrides: dict[str, str]) -> tuple[subprocess.Popen, object, Path, str]:
    tmp_dir = Path(tempfile.mkdtemp(prefix="lab6_poc_after_"))
    port = _free_port()
    issuer = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env.update(
        {
            "PYTHONUNBUFFERED": "1",
            "AUTH_PORT": str(port),
            "AUTH_ISSUER": issuer,
            "AUTH_DATABASE_URL": f"sqlite:///{(tmp_dir / 'auth.db').as_posix()}",
            "AUTH_KEYSTORE_PATH": str(tmp_dir / "auth_signing_key.p12"),
        }
    )
    env.update(env_overrides)
    log_path = tmp_dir / "auth_server.log"
    log = log_path.open("w", encoding="utf-8")
    process = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "authorization_server.main:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT_DIR,
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    return process, log, log_path, issuer


def _forge_session_cookie(secret: str, session: dict) -> str:
    """Повторяет формат Starlette SessionMiddleware: b64(json) + TimestampSigner(secret)."""
    payload = base64.b64encode(json.dumps(session).encode("utf-8"))
    return itsdangerous.TimestampSigner(secret).sign(payload).decode("utf-8")


def _authorize_params() -> dict[str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()
    return {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": SCOPES,
        "state": secrets.token_urlsafe(16),
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }


def phase_a_fail_fast() -> bool:
    process, log, log_path, _ = _launch({"AUTH_SESSION_SECRET": "", "AUTH_KEYSTORE_PASSWORD": ""})
    try:
        for _ in range(50):
            if process.poll() is not None:
                break
            time.sleep(0.2)
        failed = process.poll() is not None and process.poll() != 0
        log_text = log_path.read_text(encoding="utf-8", errors="replace")
        error_line = next(
            (line.strip()[:170] for line in log_text.splitlines() if "session_secret" in line.lower()),
            "",
        )
        print(f"[A] Запуск с пустым AUTH_SESSION_SECRET -> процесс завершён с кодом {process.poll()}; "
              f"{'fail-fast сработал' if failed else 'СЕРВЕР ЗАПУСТИЛСЯ (ожидался отказ)'}")
        if error_line:
            print(f"    Ошибка запуска: {error_line}")
        return failed and bool(error_line)
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
        log.close()


def _run_with_secret(secret: str, forged_secret: str, label: str) -> tuple[bool, bool]:
    """Запускает сервер с секретом secret и пытается войти cookie, подписанной forged_secret.

    Возвращает (rejected, issued): rejected — подделка отклонена (показана форма входа),
    issued — код авторизации выдан (cookie принята).
    """
    process, log, log_path, issuer = _launch(
        {"AUTH_SESSION_SECRET": secret, "AUTH_KEYSTORE_PASSWORD": secrets.token_urlsafe(24)}
    )
    try:
        deadline = time.time() + 30
        while time.time() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"Сервер завершился при запуске:\n{log_path.read_text(encoding='utf-8', errors='replace')}")
            try:
                if httpx.get(f"{issuer}/health", timeout=1.0).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        else:
            raise RuntimeError(f"Сервер {issuer} не стал доступен за 30 секунд")

        session = {
            "user_id": 1,
            "csrf_token": secrets.token_urlsafe(32),
            "auth_time": int(time.time()),
            "consents": [f"1:{CLIENT_ID}:{' '.join(sorted(SCOPES.split()))}"],
        }
        cookie = _forge_session_cookie(forged_secret, session)
        response = httpx.get(
            f"{issuer}/oauth2/authorize",
            params=_authorize_params(),
            cookies={SESSION_COOKIE: cookie},
            timeout=10,
            follow_redirects=False,
        )
        location = response.headers.get("location", "")
        code = parse_qs(urlsplit(location).query).get("code", [None])[0]
        rejected = response.status_code == 200 and 'action="/login"' in response.text and not code
        issued = response.status_code == 302 and code is not None
        print(f"[{label}] cookie подписана секретом: {forged_secret[:28]}... -> HTTP {response.status_code}; "
              f"{'ОТКЛОНЕНА (показана форма входа)' if rejected else ('код авторизации выдан' if issued else 'иной результат')}")
        return rejected, issued
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
        log.close()
        try:
            log_path.unlink(missing_ok=True)
        except PermissionError:
            pass


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    print("Проверка исправления: секрет сессии задаётся только через окружение, значения по умолчанию нет.\n")
    ok_a = phase_a_fail_fast()

    current_secret = secrets.token_urlsafe(48)
    ok_b, _ = _run_with_secret(current_secret, OLD_SECRET_FROM_SOURCE, "B")
    _, ok_c = _run_with_secret(current_secret, current_secret, "C")

    print()
    if ok_a and ok_b and ok_c:
        print("ИТОГ: УЯЗВИМОСТЬ УСТРАНЕНА — запуск без секрета невозможен (fail-fast),")
        print("cookie, подписанная старым секретом из исходного кода, отклоняется;")
        print("подпись корректным секретом принимается (механизм сессий работает).")
        return 0
    print(f"ИТОГ: проверка НЕ пройдена (A={ok_a}, B={ok_b}, C={ok_c}).")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
