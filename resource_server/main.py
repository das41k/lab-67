from contextlib import asynccontextmanager

from fastapi import FastAPI

from .config import get_settings
from .database import SessionLocal, init_db
from .routers import admin, manager, orders, products, public, user
from .schemas import HealthResponse
from .seed import seed_data

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    with SessionLocal() as db:
        seed_data(db, settings)
    yield


app = FastAPI(
    title="Resource Server — защищённый REST API (Orders)",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(public.router)
app.include_router(user.router)
app.include_router(products.router)
app.include_router(orders.router)
app.include_router(manager.router)
app.include_router(admin.router)


@app.get("/health", response_model=HealthResponse, tags=["Service"])
def health():
    return HealthResponse(status="ok", service=settings.app_name)
