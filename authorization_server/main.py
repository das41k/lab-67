from contextlib import asynccontextmanager

from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware

from .auth_routes import router as auth_router
from .config import get_settings
from .database import SessionLocal, init_db
from .keys import get_key_manager
from .oauth_routes import router as oauth_router
from .seed import seed_users

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    get_key_manager()
    with SessionLocal() as db:
        seed_users(db, settings)
    yield


app = FastAPI(
    title="Authorization Server — OAuth 2.0 / OIDC (Authorization Code + PKCE)",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    SessionMiddleware,
    secret_key=settings.session_secret.get_secret_value(),
    session_cookie="auth_session",
    max_age=settings.session_ttl_minutes * 60,
    same_site="lax",
    https_only=settings.session_cookie_secure,
)

app.include_router(oauth_router)
app.include_router(auth_router)


@app.get("/health", tags=["Service"])
def health():
    return {"status": "ok", "service": settings.app_name}
