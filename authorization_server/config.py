from functools import lru_cache
from pathlib import Path

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent


class Settings(BaseSettings):
    """Настройки Authorization Server, загружаемые из .env и переменных окружения с префиксом AUTH_."""

    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        env_prefix="AUTH_",
        extra="ignore",
    )

    app_name: str = "authorization-server"
    port: int = 9000
    issuer: str = "http://127.0.0.1:9000"
    database_url: str = f"sqlite:///{(BASE_DIR / 'auth.db').as_posix()}"

    # OAuth 2.0 / OIDC клиент (public client, Authorization Code + PKCE)
    client_id: str = "university-client"
    redirect_uris: str = (
        "https://oauth.pstmn.io/v1/callback,http://127.0.0.1:8765/callback"
    )
    allowed_scopes: str = "openid,profile,api.read"
    resource_audience: str = "resource-server"

    # Время жизни артефактов
    access_token_ttl_minutes: int = 10
    id_token_ttl_minutes: int = 10
    auth_code_ttl_seconds: int = 120
    session_ttl_minutes: int = 30

    # Сессия браузера (подписанная cookie)
    session_secret: SecretStr = SecretStr(
        "dev-only-session-secret-change-me-in-env-file-0123456789abcdef"
    )
    session_cookie_secure: bool = False

    # RSA-ключ подписи JWT, хранится в PKCS#12
    keystore_path: Path = BASE_DIR / "keys" / "auth_signing_key.p12"
    keystore_password: SecretStr = SecretStr("change-me-keystore-password")
    key_id: str = "lab5-auth-signing-key-1"

    # Учётные записи для первичного заполнения БД
    seed_admin_password: SecretStr = SecretStr("AdminPass123!")
    seed_manager_password: SecretStr = SecretStr("ManagerPass123!")
    seed_user_password: SecretStr = SecretStr("UserPass123!")

    @field_validator("issuer")
    @classmethod
    def _strip_trailing_slash(cls, value: str) -> str:
        return value.rstrip("/")

    @field_validator("keystore_path")
    @classmethod
    def _resolve_keystore_path(cls, value: Path) -> Path:
        return value if value.is_absolute() else BASE_DIR / value

    @property
    def redirect_uri_list(self) -> list[str]:
        return [item.strip() for item in self.redirect_uris.split(",") if item.strip()]

    @property
    def allowed_scope_list(self) -> list[str]:
        return [item.strip() for item in self.allowed_scopes.split(",") if item.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
