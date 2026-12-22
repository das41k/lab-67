import time
import uuid

import jwt

from .config import Settings
from .keys import KeyManager
from .models import User


def create_access_token(
    user: User,
    scopes: list[str],
    client_id: str,
    settings: Settings,
    keys: KeyManager,
) -> tuple[str, int]:
    """Формирует и подписывает RS256 Access Token JWT с ролями и scope."""
    issued_at = int(time.time())
    expires_in = settings.access_token_ttl_minutes * 60
    claims = {
        "iss": settings.issuer,
        "sub": user.username,
        "aud": settings.resource_audience,
        "client_id": client_id,
        "scope": " ".join(scopes),
        "roles": [user.role],
        "jti": str(uuid.uuid4()),
        "iat": issued_at,
        "exp": issued_at + expires_in,
    }
    token = jwt.encode(
        claims,
        keys.private_key,
        algorithm="RS256",
        headers={"kid": keys.kid, "typ": "at+jwt"},
    )
    return token, expires_in


def create_id_token(
    user: User,
    scopes: list[str],
    client_id: str,
    nonce: str | None,
    settings: Settings,
    keys: KeyManager,
) -> str:
    """Формирует OIDC ID Token для scope openid."""
    issued_at = int(time.time())
    claims = {
        "iss": settings.issuer,
        "sub": user.username,
        "aud": client_id,
        "iat": issued_at,
        "exp": issued_at + settings.id_token_ttl_minutes * 60,
        "auth_time": issued_at,
        "name": user.full_name,
        "preferred_username": user.username,
        "email": user.email,
        "roles": [user.role],
    }
    if nonce:
        claims["nonce"] = nonce
    return jwt.encode(
        claims,
        keys.private_key,
        algorithm="RS256",
        headers={"kid": keys.kid, "typ": "JWT"},
    )


def decode_userinfo_token(
    token: str, settings: Settings, keys: KeyManager
) -> dict:
    """Проверяет Access Token для endpoint /userinfo (подпись, issuer, audience, exp)."""
    return jwt.decode(
        token,
        keys.public_key,
        algorithms=["RS256"],
        issuer=settings.issuer,
        audience=settings.resource_audience,
        options={"require": ["exp", "iat", "iss", "aud", "sub"]},
    )
