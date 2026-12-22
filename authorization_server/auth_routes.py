import time
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .csrf import get_csrf_token, verify_csrf_token
from .database import get_db
from .models import User
from .security import hash_password, verify_password
from .web import templates

router = APIRouter(include_in_schema=False)

# Фиктивный bcrypt-хеш для выравнивания времени ответа при неизвестном логине
_DUMMY_PASSWORD_HASH = hash_password("dummy-password-for-timing")


def get_session_user(request: Request, db: Session) -> User | None:
    """Пользователь из подписанной сессии (только активный)."""
    user_id = request.session.get("user_id")
    if not isinstance(user_id, int):
        return None
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        request.session.pop("user_id", None)
        return None
    return user


def _safe_next_url(value: str | None) -> str:
    if not value:
        return "/"
    parts = urlsplit(value)
    if parts.scheme or parts.netloc or not value.startswith("/") or value.startswith("//"):
        return "/"
    return value


@router.get("/")
def index(request: Request, db: Session = Depends(get_db)):
    settings = get_settings()
    user = get_session_user(request, db)
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "issuer": settings.issuer,
            "username": user.username if user else None,
            "role": user.role if user else None,
        },
    )


@router.get("/login")
def login_page(request: Request, next: str = "/"):
    next_url = _safe_next_url(next)
    return templates.TemplateResponse(
        request,
        "login.html",
        {
            "csrf_token": get_csrf_token(request),
            "next_url": next_url,
            "error": None,
            "username": "",
        },
    )


@router.post("/login")
async def login_submit(request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    username = str(form.get("username") or "").strip()
    password = str(form.get("password") or "")
    next_url = _safe_next_url(str(form.get("next") or "/"))
    csrf_token = str(form.get("csrf_token") or "")

    if not verify_csrf_token(request, csrf_token):
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "csrf_token": get_csrf_token(request),
                "next_url": next_url,
                "error": "Сессия формы устарела. Попробуйте ещё раз.",
                "username": username,
            },
            status_code=400,
        )

    user = db.scalar(select(User).where(User.username == username))
    if user is None:
        verify_password(password, _DUMMY_PASSWORD_HASH)
        valid = False
    else:
        valid = verify_password(password, user.password_hash) and user.is_active

    if not valid:
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "csrf_token": get_csrf_token(request),
                "next_url": next_url,
                "error": "Неверный логин или пароль.",
                "username": username,
            },
            status_code=401,
        )

    request.session["user_id"] = user.id
    request.session["auth_time"] = int(time.time())
    return RedirectResponse(next_url, status_code=303)


@router.get("/logout")
def logout(request: Request):
    request.session.clear()
    return templates.TemplateResponse(request, "logged_out.html", {})
