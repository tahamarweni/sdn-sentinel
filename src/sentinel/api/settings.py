"""API runtime settings (environment variables prefixed SENTINEL_)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", env_file=None)

    bind_host: str = "127.0.0.1"
    bind_port: int = 8502
    environment: str = "production"
    # Built React app; served at "/" when present.
    web_dist: Path = Path(__file__).resolve().parents[3] / "web" / "dist"
    # Where the browser is sent to end the Cognito session (from SSM at deploy time).
    logout_url: str = "/oauth2/sign_out"
    # Public source repository: the Documentation module links repository paths to it.
    repo_url: str = "https://github.com/tahamarweni/sdn-sentinel"
    repo_branch: str = "main"
    # LOCAL DEVELOPMENT ONLY: "username:group" bypasses the proxy identity.
    # Refused when environment == "production".
    dev_identity: str | None = None

    def model_post_init(self, __context: object) -> None:
        if self.dev_identity and self.environment == "production":
            raise ValueError("SENTINEL_DEV_IDENTITY must never be set in production")
        if self.bind_host not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError("The API must bind to loopback; exposure goes through the auth proxy")


@lru_cache
def get_settings() -> Settings:
    return Settings()
