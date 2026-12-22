import base64
import hashlib
import hmac
import re

import bcrypt

VERIFIER_PATTERN = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
CHALLENGE_PATTERN = re.compile(r"^[A-Za-z0-9\-_]{43}$")


def hash_password(password: str) -> str:
    """Хеширование пароля bcrypt (соль генерируется автоматически)."""
    password_bytes = password.encode("utf-8")
    if len(password_bytes) > 72:
        raise ValueError("Пароль не должен превышать 72 байта")
    return bcrypt.hashpw(password_bytes, bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Проверка пароля по bcrypt-хешу (constant-time сравнение внутри bcrypt)."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def pkce_challenge(code_verifier: str) -> str:
    """S256 code_challenge = BASE64URL(SHA256(code_verifier))."""
    return _b64url(hashlib.sha256(code_verifier.encode("ascii")).digest())


def valid_code_verifier(code_verifier: str) -> bool:
    return bool(VERIFIER_PATTERN.fullmatch(code_verifier))


def valid_code_challenge(code_challenge: str) -> bool:
    return bool(CHALLENGE_PATTERN.fullmatch(code_challenge))


def verify_pkce(code_verifier: str, code_challenge: str) -> bool:
    if not code_verifier or not valid_code_verifier(code_verifier):
        return False
    return hmac.compare_digest(pkce_challenge(code_verifier), code_challenge)


def hash_authorization_code(code: str) -> str:
    return hashlib.sha256(code.encode("ascii")).hexdigest()
