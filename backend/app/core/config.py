"""Settings. The only place that reads the environment."""

from functools import lru_cache
from typing import Annotated, Literal, Self

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

PLACEHOLDER_PREFIX = "change-me"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: Literal["development", "production"] = "development"
    database_url: str = "postgresql+asyncpg://postgres:postgres@localhost:5435/jwt_auth"
    # Two different secrets: an access token can never be accepted as a refresh token.
    jwt_secret: str = "change-me-access-secret-at-least-32-bytes"
    jwt_refresh_secret: str = "change-me-refresh-secret-at-least-32-bytes"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    # Set to true when the site is served over HTTPS.
    cookie_secure: bool = False
    demo_email: str = "demo@example.com"
    demo_password: str = "demo-password-change-me"
    cors_origins: Annotated[list[str], NoDecode] = ["http://localhost:3000"]

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _split_origins(cls, value: object) -> object:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("cors_origins")
    @classmethod
    def _no_wildcard(cls, value: list[str]) -> list[str]:
        # Browsers refuse a wildcard origin when cookies are sent.
        if "*" in value:
            raise ValueError("CORS_ORIGINS must list explicit origins, not *")
        return value

    @model_validator(mode="after")
    def _refuse_placeholders_in_production(self) -> Self:
        if self.app_env == "production":
            for name in ("jwt_secret", "jwt_refresh_secret"):
                if getattr(self, name).startswith(PLACEHOLDER_PREFIX):
                    raise ValueError(f"{name.upper()} still has the placeholder value")
            if self.jwt_secret == self.jwt_refresh_secret:
                raise ValueError("JWT_SECRET and JWT_REFRESH_SECRET must be different")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
