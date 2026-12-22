import hmac
import secrets

from fastapi import Request


def get_csrf_token(request: Request) -> str:
    """Возвращает (или создаёт) CSRF-токен, привязанный к подписанной сессии."""
    token = request.session.get("csrf_token")
    if not isinstance(token, str) or len(token) < 32:
        token = secrets.token_urlsafe(32)
        request.session["csrf_token"] = token
    return token


def verify_csrf_token(request: Request, supplied: str) -> bool:
    """Проверяет CSRF-токен формы и погашает его после успешной проверки."""
    expected = request.session.get("csrf_token")
    if not isinstance(expected, str) or not supplied:
        return False
    if not hmac.compare_digest(expected, supplied):
        return False
    request.session.pop("csrf_token", None)
    return True
