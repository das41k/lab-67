from functools import lru_cache
from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent


class Settings(BaseSettings):
    """Настройки Resource Server (Pydantic Settings, префикс переменных RESOURCE_)."""

    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        env_prefix="RESOURCE_",
        extra="ignore",
    )

    app_name: str = "resource-server"
    port: int = 8081
    issuer: str = "http://127.0.0.1:9000"
    audience: str = "resource-server"
    required_scope: str = "api.read"
    database_url: str = f"sqlite:///{(BASE_DIR / 'resource.db').as_posix()}"
    jwks_cache_ttl_seconds: int = 300
    http_timeout_seconds: float = 5.0
    seed_demo_data: bool = True

    @field_validator("issuer")
    @classmethod
    def _strip_trailing_slash(cls, value: str) -> str:
        return value.rstrip("/")


@lru_cache
def get_settings() -> Settings:
    return Settings()
