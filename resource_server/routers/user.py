from fastapi import APIRouter

from ..dependencies import CurrentPrincipal
from ..schemas import ProfileResponse, TokenClaimsView

router = APIRouter(prefix="/api/user", tags=["User"])


@router.get("/profile", response_model=ProfileResponse)
def user_profile(principal: CurrentPrincipal):
    claims = principal.claims
    token_view = TokenClaimsView(
        sub=claims["sub"],
        iss=claims["iss"],
        aud=claims["aud"],
        client_id=claims.get("client_id"),
        scope=str(claims.get("scope") or "").split(),
        roles=list(claims.get("roles") or []),
        iat=claims["iat"],
        exp=claims["exp"],
        jti=claims["jti"],
    )
    return ProfileResponse(
        username=principal.profile.username,
        full_name=principal.profile.full_name,
        email=principal.profile.email,
        role=principal.profile.role,
        is_active=principal.profile.is_active,
        authorities=principal.authorities,
        token=token_view,
    )
