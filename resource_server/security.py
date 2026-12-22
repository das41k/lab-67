import threading
import time
from functools import lru_cache

import httpx
import jwt
from jwt import PyJWK

from .config import Settings, get_settings


class TokenValidationError(Exception):
    """JWT не прошёл проверку (подпись, срок действия, issuer, audience, claims)."""

    def __init__(self, error: str, message: str) -> None:
        super().__init__(message)
        self.error = error
        self.message = message


class JwksUnavailableError(Exception):
    """Не удалось получить метаданные/JWKS от Authorization Server."""


class JwtVerifier:
    """Проверка Access Token JWT по открытому ключу из JWKS Authorization Server."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._lock = threading.Lock()
        self._jwks_uri: str | None = None
        self._keys: dict[str, dict] = {}
        self._fetched_at: float = 0.0
        self._last_attempt_at: float = 0.0

    def _metadata_urls(self) -> list[str]:
        return [
            f"{self.settings.issuer}/.well-known/oauth-authorization-server",
            f"{self.settings.issuer}/.well-known/openid-configuration",
        ]

    def _discover_jwks_uri(self) -> str:
        if self._jwks_uri:
            return self._jwks_uri
        timeout = self.settings.http_timeout_seconds
        for url in self._metadata_urls():
            try:
                response = httpx.get(url, timeout=timeout)
                if response.status_code != 200:
                    continue
                jwks_uri = response.json().get("jwks_uri")
                if isinstance(jwks_uri, str) and jwks_uri:
                    self._jwks_uri = jwks_uri
                    return jwks_uri
            except (httpx.HTTPError, ValueError):
                continue
        fallback = f"{self.settings.issuer}/oauth2/jwks"
        self._jwks_uri = fallback
        return fallback

    def _fetch_keys(self, *, force: bool = False) -> dict[str, dict]:
        now = time.monotonic()
        ttl = self.settings.jwks_cache_ttl_seconds
        with self._lock:
            cache_fresh = bool(self._keys) and (now - self._fetched_at) < ttl
            if cache_fresh and not force:
                return self._keys
            # Защита от лавины запросов при неизвестном kid
            if force and self._keys and (now - self._last_attempt_at) < 5:
                return self._keys

            self._last_attempt_at = now
            jwks_uri = self._discover_jwks_uri()
            try:
                response = httpx.get(
                    jwks_uri, timeout=self.settings.http_timeout_seconds
                )
                response.raise_for_status()
                payload = response.json()
            except (httpx.HTTPError, ValueError) as exc:
                if self._keys:
                    return self._keys
                raise JwksUnavailableError(
                    "Authorization Server JWKS is unavailable"
                ) from exc

            keys = {
                key["kid"]: key
                for key in payload.get("keys", [])
                if key.get("kty") == "RSA"
                and key.get("use", "sig") == "sig"
                and isinstance(key.get("kid"), str)
                and key.get("alg", "RS256") == "RS256"
            }
            if not keys:
                if self._keys:
                    return self._keys
                raise JwksUnavailableError("JWKS does not contain usable RSA keys")

            self._keys = keys
            self._fetched_at = now
            return keys

    def verify(self, token: str) -> dict:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise TokenValidationError("invalid_token", "Malformed token header") from exc

        if header.get("alg") != "RS256":
            raise TokenValidationError("invalid_token", "Unsupported signing algorithm")
        if header.get("typ") not in ("at+jwt", "JWT"):
            raise TokenValidationError("invalid_token", "Unsupported token type")

        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise TokenValidationError("invalid_token", "Token header has no kid")

        jwk = self._fetch_keys().get(kid)
        if jwk is None:
            jwk = self._fetch_keys(force=True).get(kid)
        if jwk is None:
            raise TokenValidationError("invalid_token", "Unknown signing key")

        try:
            public_key = PyJWK(jwk, algorithm="RS256").key
            claims = jwt.decode(
                token,
                public_key,
                algorithms=["RS256"],
                issuer=self.settings.issuer,
                audience=self.settings.audience,
                options={
                    "require": ["exp", "iat", "iss", "aud", "sub", "jti"],
                },
            )
        except jwt.ExpiredSignatureError as exc:
            raise TokenValidationError("token_expired", "Token has expired") from exc
        except jwt.InvalidTokenError as exc:
            raise TokenValidationError("invalid_token", "Invalid token") from exc

        roles = claims.get("roles", [])
        if not isinstance(roles, list) or not all(isinstance(role, str) for role in roles):
            raise TokenValidationError("invalid_token", "Invalid roles claim")

        scope = claims.get("scope", "")
        if not isinstance(scope, str):
            raise TokenValidationError("invalid_token", "Invalid scope claim")

        return claims


@lru_cache
def get_verifier() -> JwtVerifier:
    return JwtVerifier(get_settings())
