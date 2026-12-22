from dataclasses import dataclass
from typing import Annotated, Callable

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .database import get_db
from .models import UserProfile
from .security import (
    JwksUnavailableError,
    TokenValidationError,
    get_verifier,
)

bearer_scheme = HTTPBearer(auto_error=False, description="JWT Access Token (Bearer)")


@dataclass(slots=True)
class Principal:
    """Аутентифицированный субъект: claims JWT, роли, scopes и профиль из БД."""

    username: str
    claims: dict
    roles: list[str]
    scopes: list[str]
    profile: UserProfile

    @property
    def authorities(self) -> list[str]:
        """Преобразование claims в authorities: ROLE_<role> и SCOPE_<scope>."""
        return [f"ROLE_{role}" for role in self.roles] + [
            f"SCOPE_{scope}" for scope in self.scopes
        ]

    def has_any_role(self, *roles: str) -> bool:
        return any(role in self.roles for role in roles)

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes


def get_principal(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> Principal:
    """Проверяет Bearer JWT, требуемый scope api.read и активность профиля пользователя."""
    settings = get_settings()

    if (
        credentials is None
        or credentials.scheme.lower() != "bearer"
        or not credentials.credentials
    ):
        raise HTTPException(
            status_code=401,
            detail="Требуется заголовок Authorization: Bearer <access_token>",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        claims = get_verifier().verify(credentials.credentials)
    except TokenValidationError as exc:
        raise HTTPException(
            status_code=401,
            detail=f"Недействительный токен: {exc.message}",
            headers={
                "WWW-Authenticate": (
                    f'Bearer error="{exc.error}", '
                    f'error_description="{exc.message}"'
                )
            },
        ) from exc
    except JwksUnavailableError as exc:
        raise HTTPException(
            status_code=503,
            detail="Authorization Server недоступен: не удалось получить JWKS",
        ) from exc

    scope_claim = claims.get("scope", "")
    scopes = scope_claim.split() if isinstance(scope_claim, str) else []
    roles = list(claims.get("roles", []))

    if settings.required_scope not in scopes:
        raise HTTPException(
            status_code=403,
            detail=f"Недостаточно прав: требуется scope {settings.required_scope}",
            headers={
                "WWW-Authenticate": (
                    f'Bearer error="insufficient_scope", '
                    f'scope="{settings.required_scope}"'
                )
            },
        )

    username = claims["sub"]
    profile = db.scalar(select(UserProfile).where(UserProfile.username == username))
    if profile is None:
        raise HTTPException(status_code=403, detail="Профиль пользователя отсутствует в Resource Server")
    if not profile.is_active:
        raise HTTPException(status_code=403, detail="Учётная запись пользователя заблокирована")

    return Principal(
        username=username,
        claims=claims,
        roles=roles,
        scopes=scopes,
        profile=profile,
    )


def require_roles(*allowed_roles: str) -> Callable:
    """Фабрика зависимостей для проверки ролей (аналог hasRole / hasAnyRole)."""

    def dependency(
        principal: Annotated[Principal, Depends(get_principal)],
    ) -> Principal:
        if not principal.has_any_role(*allowed_roles):
            raise HTTPException(
                status_code=403,
                detail=(
                    "Недостаточно прав. Требуется одна из ролей: "
                    + ", ".join(allowed_roles)
                ),
            )
        return principal

    return dependency


CurrentPrincipal = Annotated[Principal, Depends(get_principal)]
AdminPrincipal = Annotated[Principal, Depends(require_roles("ADMIN"))]
ManagerPrincipal = Annotated[Principal, Depends(require_roles("ADMIN", "MANAGER"))]
DbSession = Annotated[Session, Depends(get_db)]
