from fastapi import APIRouter

from ..dependencies import AdminPrincipal, DbSession
from ..schemas import UserProfileRead, UserStatusUpdate
from ..services import list_user_profiles, update_user_status

router = APIRouter(prefix="/api/admin", tags=["Admin"])


@router.get("/users", response_model=list[UserProfileRead])
def admin_users(_principal: AdminPrincipal, db: DbSession):
    return list_user_profiles(db)


@router.patch("/users/{username}/status", response_model=UserProfileRead)
def change_user_status(
    username: str,
    payload: UserStatusUpdate,
    principal: AdminPrincipal,
    db: DbSession,
):
    return update_user_status(db, username, payload.is_active, principal)
