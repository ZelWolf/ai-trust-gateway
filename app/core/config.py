from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Central runtime configuration loaded from the environment and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    groq_api_key: SecretStr | None = None
    sentinel_api_keys: str = ""
    sentinel_gateway_key: str | None = None
    inspect_rate_limit: str = "10/minute"
    policy_score_threshold: float = 0.16
    chroma_persist_directory: str = "./chroma_data"
    sqlite_dir: str = "./data"
    max_request_body_bytes: int = Field(default=262144, ge=1)
    max_prompt_chars: int = Field(default=200_000, ge=1)
    layer1_timeout_seconds: float = Field(default=5.0, gt=0)
    llm_timeout_seconds: float = Field(default=30.0, gt=0)
    log_level: str = "INFO"
    anonymized_telemetry: bool = False
    gateway_base_url: str = "http://gateway-api:8000"

    @property
    def api_key_set(self) -> set[str]:
        return {key.strip() for key in self.sentinel_api_keys.split(",") if key.strip()}

    def missing_required_config(self) -> list[str]:
        missing: list[str] = []
        groq_value = self.groq_api_key.get_secret_value() if self.groq_api_key else ""
        if not groq_value.strip():
            missing.append("GROQ_API_KEY")
        if not self.api_key_set:
            missing.append("SENTINEL_API_KEYS")
        return missing

    def config_ready(self) -> bool:
        return not self.missing_required_config()

    def secret_values(self) -> list[str]:
        values: list[str] = []
        if self.groq_api_key:
            groq_value = self.groq_api_key.get_secret_value().strip()
            if groq_value:
                values.append(groq_value)
        values.extend(sorted(self.api_key_set))
        if self.sentinel_gateway_key and self.sentinel_gateway_key.strip():
            values.append(self.sentinel_gateway_key.strip())
        return values


@lru_cache
def get_settings() -> Settings:
    return Settings()
