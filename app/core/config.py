from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

FailureMode = Literal["fail_closed", "fail_open"]
FailureTier = Literal["layer1", "layer2", "outbound"]
PipelineMode = Literal["full", "fast"]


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
    sentinel_admin_key: SecretStr | None = None
    sentinel_default_mode: PipelineMode = "full"
    inspect_rate_limit: str = "10/minute"
    chat_rate_limit: str = "5/minute"
    policy_score_threshold: float = 0.16
    policy_directory: str = "app/security/policies"
    chroma_persist_directory: str = "./chroma_data"
    sqlite_dir: str = "./data"
    layer2_cache_ttl_seconds: float = Field(default=300.0, gt=0)
    layer2_cache_maxsize: int = Field(default=1024, ge=1)
    policy_cache_ttl_seconds: float = Field(default=300.0, gt=0)
    policy_cache_maxsize: int = Field(default=1024, ge=1)
    max_request_body_bytes: int = Field(default=262144, ge=1)
    max_prompt_chars: int = Field(default=200_000, ge=1)
    layer1_timeout_seconds: float = Field(default=5.0, gt=0)
    llm_timeout_seconds: float = Field(default=30.0, gt=0)
    log_level: str = "INFO"
    anonymized_telemetry: bool = False
    gateway_base_url: str = "http://gateway-api:8000"
    upstream_base_url: str = "https://api.groq.com/openai/v1"
    upstream_api_key: SecretStr | None = None
    upstream_default_model: str = "openai/gpt-oss-120b"
    upstream_timeout_seconds: float | None = Field(default=None, gt=0)
    stream_scan_window_chars: int = Field(default=512, ge=1)
    failure_mode_layer1: FailureMode = "fail_closed"
    failure_mode_layer2: FailureMode = "fail_closed"
    failure_mode_outbound: FailureMode = "fail_closed"

    @property
    def api_key_set(self) -> set[str]:
        return {key.strip() for key in self.sentinel_api_keys.split(",") if key.strip()}

    @property
    def resolved_upstream_timeout_seconds(self) -> float:
        if self.upstream_timeout_seconds is not None:
            return self.upstream_timeout_seconds
        return self.llm_timeout_seconds

    @property
    def chat_completions_url(self) -> str:
        return f"{self.upstream_base_url.rstrip('/')}/chat/completions"

    def resolved_upstream_api_key(self) -> str:
        if self.upstream_api_key:
            upstream_value = self.upstream_api_key.get_secret_value().strip()
            if upstream_value:
                return upstream_value
        if self.groq_api_key:
            return self.groq_api_key.get_secret_value().strip()
        return ""

    def failure_mode_for(self, tier: FailureTier) -> FailureMode:
        mapping: dict[FailureTier, FailureMode] = {
            "layer1": self.failure_mode_layer1,
            "layer2": self.failure_mode_layer2,
            "outbound": self.failure_mode_outbound,
        }
        return mapping[tier]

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
        if self.upstream_api_key:
            upstream_value = self.upstream_api_key.get_secret_value().strip()
            if upstream_value:
                values.append(upstream_value)
        values.extend(sorted(self.api_key_set))
        if self.sentinel_gateway_key and self.sentinel_gateway_key.strip():
            values.append(self.sentinel_gateway_key.strip())
        if self.sentinel_admin_key:
            admin_value = self.sentinel_admin_key.get_secret_value().strip()
            if admin_value:
                values.append(admin_value)
        return values

    def resolved_admin_key(self) -> str:
        if self.sentinel_admin_key is None:
            return ""
        return self.sentinel_admin_key.get_secret_value().strip()


@lru_cache
def get_settings() -> Settings:
    return Settings()
