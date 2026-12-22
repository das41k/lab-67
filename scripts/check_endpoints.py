"""Демонстрационная проверка запущенных серверов ЛР 5 (без вывода секретов).

Запуск: python scripts/check_endpoints.py
Скрипт обращается только к публичным endpoints и не выводит токены,
пароли и приватные ключи.
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.parse
import urllib.request

AUTH = "http://127.0.0.1:9000"
RESOURCE = "http://127.0.0.1:8081"

# URL открывается только по схемам http/https: urllib поддерживает file:// и
# прочие схемы (Bandit B310, Semgrep dynamic-urllib-use-detected, CWE-918).
ALLOWED_URL_SCHEMES = ("http", "https")
_opener = urllib.request.build_opener()


def _validate_url_scheme(url: str) -> str:
    scheme = (urllib.parse.urlsplit(url).scheme or "").lower()
    if scheme not in ALLOWED_URL_SCHEMES:
        raise ValueError(
            f"Недопустимая схема URL: {scheme or '(не указана)'}; разрешены только http и https"
        )
    return url


def get(url: str) -> tuple[int, dict]:
    _validate_url_scheme(url)
    try:
        with _opener.open(url, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    print(f"[1] GET {AUTH}/health")
    status, body = get(f"{AUTH}/health")
    print(f"    {status} OK  {json.dumps(body, ensure_ascii=False)}")

    print(f"[2] GET {RESOURCE}/health")
    status, body = get(f"{RESOURCE}/health")
    print(f"    {status} OK  {json.dumps(body, ensure_ascii=False)}")
    print()

    print("[3] OIDC Discovery: GET /.well-known/openid-configuration")
    status, meta = get(f"{AUTH}/.well-known/openid-configuration")
    print(f"    HTTP {status}; issuer = {meta['issuer']}")
    for key in ("authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint"):
        print(f"    {key:<22}= {meta[key]}")
    print(f"    scopes_supported      = {' '.join(meta['scopes_supported'])}")
    print(f"    grant_types_supported = {', '.join(meta['grant_types_supported'])}")
    print(f"    code_challenge_methods= {', '.join(meta['code_challenge_methods_supported'])}")
    print()

    print(f"[4] JWKS: GET {AUTH}/oauth2/jwks")
    status, jwks = get(f"{AUTH}/oauth2/jwks")
    keys = jwks.get("keys", [])
    print(f"    HTTP {status}; keys = {len(keys)} (только публичный ключ)")
    for key in keys:
        print(f"    kty={key['kty']}  alg={key['alg']}  use={key['use']}  kid={key['kid']}")
        print(f"    e={key['e']}; n=<модуль 2048 бит, {len(key['n'])} симв. base64url — не выводится>")
    print()

    print(f"[5] GET {RESOURCE}/api/public/info (без токена)")
    status, body = get(f"{RESOURCE}/api/public/info")
    print(f"    HTTP {status}; service = {body['service']}; message = {body['message']}")
    print()

    print(f"[6] GET {RESOURCE}/api/user/profile (без токена)")
    status, body = get(f"{RESOURCE}/api/user/profile")
    print(f"    HTTP {status}; detail = {body['detail']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
