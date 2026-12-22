import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .auth_routes import get_session_user
from .config import get_settings
from .csrf import get_csrf_token, verify_csrf_token
from .database import get_db, utcnow
from .keys import get_key_manager
from .models import AuthorizationCode, User
from .oauth_logic import (
    AUTHORIZE_PARAM_NAMES,
    SCOPE_DESCRIPTIONS,
    AuthorizeRequestError,
    authorize_error_response,
    authorize_next_url,
    consent_key,
    error_redirect,
    has_consent,
    issue_code_redirect,
    remember_consent,
    validate_authorize_params,
)
from .schemas import (
    JwksResponse,
    OidcConfiguration,
    OAuthServerMetadata,
    UserInfoResponse,
)
from .security import (
    hash_authorization_code,
    verify_pkce,
)
from .tokens import (
    create_access_token,
    create_id_token,
    decode_userinfo_token,
)
from .web import templates

router = APIRouter(tags=["OAuth 2.0 / OIDC"])
bearer_scheme = HTTPBearer(auto_error=False)


def _token_error(error: str, description: str, status_code: int = 400) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": error, "error_description": description},
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


@router.get("/oauth2/authorize", include_in_schema=False)
def authorize_endpoint(request: Request, db: Session = Depends(get_db)):
    settings = get_settings()
    params = dict(request.query_params)

    try:
        authorize_req = validate_authorize_params(params, settings)
    except AuthorizeRequestError as exc:
        return authorize_error_response(request, exc)

    user = get_session_user(request, db)
    force_login = "login" in authorize_req.prompt

    if user is None or force_login:
        if "none" in authorize_req.prompt:
            return error_redirect(
                "login_required",
                "User is not authenticated",
                authorize_req.redirect_uri,
                authorize_req.state,
            )
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "csrf_token": get_csrf_token(request),
                "next_url": authorize_next_url(params),
                "error": None,
                "username": "",
            },
        )

    ckey = consent_key(user.id, authorize_req.client_id, authorize_req.scopes)
    needs_consent = "consent" in authorize_req.prompt or not has_consent(request, ckey)
    if needs_consent:
        if "none" in authorize_req.prompt:
            return error_redirect(
                "consent_required",
                "User consent is required",
                authorize_req.redirect_uri,
                authorize_req.state,
            )
        hidden_params = {
            name: params[name]
            for name in AUTHORIZE_PARAM_NAMES
            if params.get(name) not in (None, "")
        }
        scopes = [
            (scope, SCOPE_DESCRIPTIONS.get(scope, "")) for scope in authorize_req.scopes
        ]
        return templates.TemplateResponse(
            request,
            "consent.html",
            {
                "csrf_token": get_csrf_token(request),
                "hidden_params": hidden_params,
                "user": user,
                "client_id": authorize_req.client_id,
                "scopes": scopes,
            },
        )

    return issue_code_redirect(db, authorize_req, user, settings)


@router.post("/oauth2/consent", include_in_schema=False)
async def consent_endpoint(request: Request, db: Session = Depends(get_db)):
    settings = get_settings()
    form = await request.form()
    csrf_token = str(form.get("csrf_token") or "")
    decision = str(form.get("decision") or "")
    params = {
        name: str(form.get(name))
        for name in AUTHORIZE_PARAM_NAMES
        if form.get(name) is not None
    }

    if not verify_csrf_token(request, csrf_token):
        return templates.TemplateResponse(
            request,
            "error.html",
            {"error": "invalid_request", "description": "CSRF token is invalid or expired"},
            status_code=400,
        )

    try:
        authorize_req = validate_authorize_params(params, settings)
    except AuthorizeRequestError as exc:
        return authorize_error_response(request, exc)

    user = get_session_user(request, db)
    if user is None:
        return error_redirect(
            "login_required",
            "User session has expired",
            authorize_req.redirect_uri,
            authorize_req.state,
        )

    if decision != "approve":
        return error_redirect(
            "access_denied",
            "The resource owner denied the request",
            authorize_req.redirect_uri,
            authorize_req.state,
        )

    ckey = consent_key(user.id, authorize_req.client_id, authorize_req.scopes)
    remember_consent(request, ckey)
    return issue_code_redirect(db, authorize_req, user, settings)


@router.post("/oauth2/token", include_in_schema=False)
async def token_endpoint(request: Request, db: Session = Depends(get_db)):
    settings = get_settings()
    form = await request.form()

    grant_type = str(form.get("grant_type") or "")
    client_id = str(form.get("client_id") or "")

    if not client_id or client_id != settings.client_id:
        return _token_error("invalid_client", "Unknown or missing client_id")
    if grant_type != "authorization_code":
        return _token_error("unsupported_grant_type", "Only authorization_code is supported")

    code = str(form.get("code") or "")
    redirect_uri = str(form.get("redirect_uri") or "")
    code_verifier = str(form.get("code_verifier") or "")
    if not code or not redirect_uri or not code_verifier:
        return _token_error(
            "invalid_request", "code, redirect_uri and code_verifier are required"
        )

    record = db.scalar(
        select(AuthorizationCode).where(
            AuthorizationCode.code_hash == hash_authorization_code(code)
        )
    )
    if record is None:
        return _token_error("invalid_grant", "Invalid authorization code")
    if record.used_at is not None:
        return _token_error("invalid_grant", "Authorization code has already been used")
    if utcnow() >= record.expires_at:
        return _token_error("invalid_grant", "Authorization code has expired")
    if record.client_id != client_id:
        return _token_error("invalid_grant", "client_id does not match")
    if record.redirect_uri != redirect_uri:
        return _token_error("invalid_grant", "redirect_uri does not match")
    if record.code_challenge_method != "S256" or not verify_pkce(
        code_verifier, record.code_challenge
    ):
        return _token_error("invalid_grant", "PKCE verification failed")

    user = db.get(User, record.user_id)
    if user is None or not user.is_active:
        return _token_error("invalid_grant", "User is not active")

    result = db.execute(
        update(AuthorizationCode)
        .where(
            AuthorizationCode.id == record.id,
            AuthorizationCode.used_at.is_(None),
        )
        .values(used_at=utcnow())
    )
    db.commit()
    if result.rowcount != 1:
        return _token_error("invalid_grant", "Authorization code has already been used")

    settings = get_settings()
    keys = get_key_manager()
    scopes = record.scope.split()
    access_token, expires_in = create_access_token(
        user, scopes, client_id, settings, keys
    )
    content = {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "scope": record.scope,
    }
    if "openid" in scopes:
        content["id_token"] = create_id_token(
            user, scopes, client_id, record.nonce, settings, keys
        )

    return JSONResponse(
        content=content,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


@router.get("/oauth2/jwks", response_model=JwksResponse, tags=["OIDC / JWKS"])
def jwks_endpoint():
    return get_key_manager().jwks()


@router.get(
    "/.well-known/oauth-authorization-server",
    response_model=OAuthServerMetadata,
    tags=["Metadata"],
)
def oauth_metadata():
    settings = get_settings()
    issuer = settings.issuer
    return OAuthServerMetadata(
        issuer=issuer,
        authorization_endpoint=f"{issuer}/oauth2/authorize",
        token_endpoint=f"{issuer}/oauth2/token",
        jwks_uri=f"{issuer}/oauth2/jwks",
        response_types_supported=["code"],
        grant_types_supported=["authorization_code"],
        token_endpoint_auth_methods_supported=["none"],
        code_challenge_methods_supported=["S256"],
        scopes_supported=settings.allowed_scope_list,
    )


@router.get(
    "/.well-known/openid-configuration",
    response_model=OidcConfiguration,
    tags=["Metadata"],
)
def oidc_configuration():
    settings = get_settings()
    issuer = settings.issuer
    return OidcConfiguration(
        issuer=issuer,
        authorization_endpoint=f"{issuer}/oauth2/authorize",
        token_endpoint=f"{issuer}/oauth2/token",
        userinfo_endpoint=f"{issuer}/userinfo",
        jwks_uri=f"{issuer}/oauth2/jwks",
        response_types_supported=["code"],
        grant_types_supported=["authorization_code"],
        token_endpoint_auth_methods_supported=["none"],
        code_challenge_methods_supported=["S256"],
        scopes_supported=settings.allowed_scope_list,
        subject_types_supported=["public"],
        id_token_signing_alg_values_supported=["RS256"],
        claims_supported=[
            "sub",
            "iss",
            "aud",
            "exp",
            "iat",
            "auth_time",
            "nonce",
            "name",
            "preferred_username",
            "email",
            "roles",
        ],
    )


@router.get("/userinfo", response_model=UserInfoResponse, tags=["OIDC / JWKS"])
def userinfo_endpoint(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=401,
            detail="Bearer access token is required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        claims = decode_userinfo_token(
            credentials.credentials, settings, get_key_manager()
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=401,
            detail="Access token has expired",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail="Invalid access token",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )

    scopes = str(claims.get("scope") or "").split()
    if "openid" not in scopes:
        raise HTTPException(
            status_code=403,
            detail="Scope openid is required",
            headers={
                "WWW-Authenticate": 'Bearer error="insufficient_scope", scope="openid"'
            },
        )

    user = db.scalar(select(User).where(User.username == claims.get("sub")))
    if user is None or not user.is_active:
        raise HTTPException(status_code=401, detail="User is not active")

    return UserInfoResponse(
        sub=user.username,
        name=user.full_name,
        preferred_username=user.username,
        email=user.email,
        roles=[user.role],
    )
