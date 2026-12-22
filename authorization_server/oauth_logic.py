import secrets
from dataclasses import dataclass
from datetime import timedelta
from typing import Mapping
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from fastapi import Request
from fastapi.responses import RedirectResponse
from sqlalchemy import delete
from sqlalchemy.orm import Session

from .config import Settings
from .database import utcnow
from .models import AuthorizationCode, User
from .security import hash_authorization_code, valid_code_challenge
from .web import templates

AUTHORIZE_PARAM_NAMES = (
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "code_challenge",
    "code_challenge_method",
    "nonce",
)

SCOPE_DESCRIPTIONS = {
    "openid": "вход через OpenID Connect и получение ID Token",
    "profile": "чтение базовых данных профиля (имя, логин, email)",
    "api.read": "доступ к защищённому REST API Resource Server",
}

PROMPT_VALUES = {"login", "consent", "none"}


@dataclass(slots=True)
class AuthorizeRequest:
    response_type: str
    client_id: str
    redirect_uri: str
    scopes: list[str]
    state: str | None
    code_challenge: str
    code_challenge_method: str
    nonce: str | None
    prompt: set[str]


class AuthorizeRequestError(Exception):
    """Ошибка валидации запроса авторизации (с признаком, можно ли вернуть redirect с error)."""

    def __init__(
        self,
        error: str,
        description: str,
        *,
        redirectable: bool = False,
        redirect_uri: str | None = None,
        state: str | None = None,
    ) -> None:
        super().__init__(description)
        self.error = error
        self.description = description
        self.redirectable = redirectable
        self.redirect_uri = redirect_uri
        self.state = state


def validate_authorize_params(
    params: Mapping[str, str], settings: Settings
) -> AuthorizeRequest:
    client_id = (params.get("client_id") or "").strip()
    if client_id != settings.client_id:
        raise AuthorizeRequestError("invalid_client", "Unknown client_id")

    redirect_uri = params.get("redirect_uri") or ""
    if redirect_uri not in settings.redirect_uri_list:
        raise AuthorizeRequestError("invalid_request", "redirect_uri is not registered")

    state = params.get("state") or None
    if state and len(state) > 512:
        raise AuthorizeRequestError(
            "invalid_request",
            "state parameter is too long",
            redirectable=True,
            redirect_uri=redirect_uri,
            state=None,
        )

    def fail(error: str, description: str) -> None:
        raise AuthorizeRequestError(
            error,
            description,
            redirectable=True,
            redirect_uri=redirect_uri,
            state=state,
        )

    if params.get("response_type") != "code":
        fail("unsupported_response_type", "Only response_type=code is supported")

    raw_scope = (params.get("scope") or "").strip()
    scopes = list(dict.fromkeys(raw_scope.split())) if raw_scope else ["api.read"]
    if not scopes or any(scope not in settings.allowed_scope_list for scope in scopes):
        fail("invalid_scope", "Requested scope is not allowed")

    code_challenge = params.get("code_challenge") or ""
    code_challenge_method = params.get("code_challenge_method") or ""
    if not code_challenge or code_challenge_method != "S256" or not valid_code_challenge(code_challenge):
        fail("invalid_request", "PKCE with code_challenge_method=S256 is required")

    nonce = params.get("nonce") or None
    if nonce and len(nonce) > 255:
        fail("invalid_request", "nonce parameter is too long")

    prompt = set((params.get("prompt") or "").split())
    if not prompt.issubset(PROMPT_VALUES):
        fail("invalid_request", "Unsupported prompt value")
    if "none" in prompt and len(prompt) > 1:
        fail("invalid_request", "prompt=none cannot be combined with other values")

    return AuthorizeRequest(
        response_type="code",
        client_id=client_id,
        redirect_uri=redirect_uri,
        scopes=scopes,
        state=state,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        nonce=nonce,
        prompt=prompt,
    )


def build_redirect(uri: str, params: Mapping[str, str | None]) -> str:
    parts = urlsplit(uri)
    query = parse_qsl(parts.query, keep_blank_values=True)
    query.extend((key, value) for key, value in params.items() if value is not None)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


def error_redirect(error: str, description: str, redirect_uri: str, state: str | None) -> RedirectResponse:
    url = build_redirect(
        redirect_uri,
        {"error": error, "error_description": description, "state": state},
    )
    return RedirectResponse(url, status_code=302)


def authorize_error_response(request: Request, exc: AuthorizeRequestError):
    if exc.redirectable and exc.redirect_uri:
        return error_redirect(exc.error, exc.description, exc.redirect_uri, exc.state)
    return templates.TemplateResponse(
        request,
        "error.html",
        {"error": exc.error, "description": exc.description},
        status_code=400,
    )


def authorize_next_url(params: Mapping[str, str]) -> str:
    """URL /oauth2/authorize без prompt (для возврата после формы входа)."""
    query = {
        key: params[key]
        for key in AUTHORIZE_PARAM_NAMES
        if params.get(key) not in (None, "")
    }
    return "/oauth2/authorize?" + urlencode(query)


def consent_key(user_id: int, client_id: str, scopes: list[str]) -> str:
    return f"{user_id}:{client_id}:{' '.join(sorted(scopes))}"


def has_consent(request: Request, key: str) -> bool:
    consents = request.session.get("consents", [])
    return isinstance(consents, list) and key in consents


def remember_consent(request: Request, key: str) -> None:
    consents = request.session.get("consents", [])
    if not isinstance(consents, list):
        consents = []
    if key not in consents:
        consents.append(key)
    request.session["consents"] = consents[-20:]


def issue_authorization_code(
    db: Session, authorize: AuthorizeRequest, user: User, settings: Settings
) -> str:
    db.execute(delete(AuthorizationCode).where(AuthorizationCode.expires_at < utcnow()))
    raw_code = secrets.token_urlsafe(32)
    expires_at = utcnow() + timedelta(seconds=settings.auth_code_ttl_seconds)
    db.add(
        AuthorizationCode(
            code_hash=hash_authorization_code(raw_code),
            client_id=authorize.client_id,
            user_id=user.id,
            username=user.username,
            redirect_uri=authorize.redirect_uri,
            scope=" ".join(authorize.scopes),
            code_challenge=authorize.code_challenge,
            code_challenge_method=authorize.code_challenge_method,
            nonce=authorize.nonce,
            expires_at=expires_at,
        )
    )
    db.commit()
    return raw_code


def issue_code_redirect(
    db: Session, authorize: AuthorizeRequest, user: User, settings: Settings
) -> RedirectResponse:
    code = issue_authorization_code(db, authorize, user, settings)
    url = build_redirect(
        authorize.redirect_uri, {"code": code, "state": authorize.state}
    )
    return RedirectResponse(url, status_code=302)
