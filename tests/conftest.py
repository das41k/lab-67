from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest

from tests.helpers import PASSWORDS, issue_token

ROOT_DIR = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@dataclass
class ServerInfo:
    auth_url: str
    resource_url: str
    tmp_dir: Path
    keystore_path: Path
    keystore_password: str
    redirect_uri: str
    client_id: str
    key_id: str
    audience: str = "resource-server"


def _wait_healthy(url: str, process: subprocess.Popen, log_path: Path) -> None:
    deadline = time.time() + 25
    while time.time() < deadline:
        if process.poll() is not None:
            log_text = log_path.read_text(encoding="utf-8", errors="replace")
            raise RuntimeError(f"Сервер {url} завершился при запуске:\n{log_text}")
        try:
            response = httpx.get(f"{url}/health", timeout=1.0)
            if response.status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.2)
    log_text = log_path.read_text(encoding="utf-8", errors="replace")
    raise RuntimeError(f"Сервер {url} не стал доступен за 25 секунд:\n{log_text}")


@pytest.fixture(scope="session")
def servers(tmp_path_factory):
    tmp_dir: Path = tmp_path_factory.mktemp("lab5_servers")
    auth_port = _free_port()
    resource_port = _free_port()
    auth_url = f"http://127.0.0.1:{auth_port}"
    resource_url = f"http://127.0.0.1:{resource_port}"

    keystore_path = tmp_dir / "auth_signing_key.p12"
    keystore_password = "test-keystore-password"
    key_id = "lab5-auth-signing-key-1"

    env = os.environ.copy()
    env.update(
        {
            "PYTHONUNBUFFERED": "1",
            "AUTH_PORT": str(auth_port),
            "AUTH_ISSUER": auth_url,
            "AUTH_DATABASE_URL": f"sqlite:///{(tmp_dir / 'auth.db').as_posix()}",
            "AUTH_KEYSTORE_PATH": str(keystore_path),
            "AUTH_KEYSTORE_PASSWORD": keystore_password,
            "AUTH_KEY_ID": key_id,
            "AUTH_SESSION_SECRET": "test-session-secret-0123456789abcdefghijklmnopqrstuvwxyz",
            "AUTH_CLIENT_ID": "university-client",
            "AUTH_REDIRECT_URIS": "https://oauth.pstmn.io/v1/callback,http://127.0.0.1:8765/callback",
            "AUTH_ALLOWED_SCOPES": "openid,profile,api.read",
            "AUTH_RESOURCE_AUDIENCE": "resource-server",
            "AUTH_ACCESS_TOKEN_TTL_MINUTES": "10",
            "AUTH_ID_TOKEN_TTL_MINUTES": "10",
            "AUTH_AUTH_CODE_TTL_SECONDS": "120",
            "AUTH_SEED_ADMIN_PASSWORD": PASSWORDS["admin"],
            "AUTH_SEED_MANAGER_PASSWORD": PASSWORDS["manager"],
            "AUTH_SEED_USER_PASSWORD": PASSWORDS["user"],
            "RESOURCE_PORT": str(resource_port),
            "RESOURCE_ISSUER": auth_url,
            "RESOURCE_AUDIENCE": "resource-server",
            "RESOURCE_REQUIRED_SCOPE": "api.read",
            "RESOURCE_DATABASE_URL": f"sqlite:///{(tmp_dir / 'resource.db').as_posix()}",
            "RESOURCE_SEED_DEMO_DATA": "true",
            "RESOURCE_JWKS_CACHE_TTL_SECONDS": "300",
        }
    )

    auth_log_path = tmp_dir / "auth_server.log"
    resource_log_path = tmp_dir / "resource_server.log"
    auth_log = auth_log_path.open("w", encoding="utf-8")
    resource_log = resource_log_path.open("w", encoding="utf-8")

    auth_process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "authorization_server.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(auth_port),
        ],
        cwd=ROOT_DIR,
        env=env,
        stdout=auth_log,
        stderr=subprocess.STDOUT,
    )
    resource_process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "resource_server.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(resource_port),
        ],
        cwd=ROOT_DIR,
        env=env,
        stdout=resource_log,
        stderr=subprocess.STDOUT,
    )

    try:
        _wait_healthy(auth_url, auth_process, auth_log_path)
        _wait_healthy(resource_url, resource_process, resource_log_path)
        yield ServerInfo(
            auth_url=auth_url,
            resource_url=resource_url,
            tmp_dir=tmp_dir,
            keystore_path=keystore_path,
            keystore_password=keystore_password,
            redirect_uri="https://oauth.pstmn.io/v1/callback",
            client_id="university-client",
            key_id=key_id,
        )
    finally:
        for process in (resource_process, auth_process):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
        auth_log.close()
        resource_log.close()


@pytest.fixture(scope="session")
def token_factory(servers):
    cache: dict[tuple[str, str], dict] = {}

    def get_token(username: str, scope: str = "openid profile api.read") -> dict:
        key = (username, scope)
        if key not in cache:
            cache[key] = issue_token(servers, username, scope=scope)
        return cache[key]

    return get_token
