from app.core.config import Settings, get_settings


def test_settings_defaults(monkeypatch) -> None:
    monkeypatch.delenv("INSPECT_RATE_LIMIT", raising=False)
    monkeypatch.delenv("CHAT_RATE_LIMIT", raising=False)
    monkeypatch.delenv("POLICY_SCORE_THRESHOLD", raising=False)
    monkeypatch.delenv("MAX_REQUEST_BODY_BYTES", raising=False)
    monkeypatch.delenv("LAYER1_TIMEOUT_SECONDS", raising=False)
    monkeypatch.delenv("LLM_TIMEOUT_SECONDS", raising=False)
    monkeypatch.delenv("CHROMA_PERSIST_DIRECTORY", raising=False)
    monkeypatch.delenv("UPSTREAM_BASE_URL", raising=False)
    monkeypatch.delenv("UPSTREAM_API_KEY", raising=False)
    monkeypatch.delenv("UPSTREAM_DEFAULT_MODEL", raising=False)
    monkeypatch.delenv("UPSTREAM_TIMEOUT_SECONDS", raising=False)
    monkeypatch.delenv("STREAM_SCAN_WINDOW_CHARS", raising=False)
    monkeypatch.delenv("FAILURE_MODE_LAYER1", raising=False)
    monkeypatch.delenv("FAILURE_MODE_LAYER2", raising=False)
    monkeypatch.delenv("FAILURE_MODE_OUTBOUND", raising=False)
    monkeypatch.delenv("SENTINEL_DEFAULT_MODE", raising=False)
    monkeypatch.delenv("SENTINEL_ADMIN_KEY", raising=False)
    monkeypatch.delenv("POLICY_DIRECTORY", raising=False)
    monkeypatch.delenv("LAYER2_CACHE_TTL_SECONDS", raising=False)
    monkeypatch.delenv("LAYER2_CACHE_MAXSIZE", raising=False)
    monkeypatch.delenv("POLICY_CACHE_TTL_SECONDS", raising=False)
    monkeypatch.delenv("POLICY_CACHE_MAXSIZE", raising=False)
    settings = Settings(_env_file=None)

    assert settings.inspect_rate_limit == "10/minute"
    assert settings.chat_rate_limit == "5/minute"
    assert settings.policy_score_threshold == 0.16
    assert settings.max_request_body_bytes == 262144
    assert settings.layer1_timeout_seconds == 5.0
    assert settings.llm_timeout_seconds == 30.0
    assert settings.chroma_persist_directory == "./chroma_data"
    assert settings.upstream_base_url == "https://api.groq.com/openai/v1"
    assert settings.upstream_default_model == "openai/gpt-oss-120b"
    assert settings.resolved_upstream_timeout_seconds == 30.0
    assert settings.stream_scan_window_chars == 512
    assert settings.failure_mode_layer1 == "fail_closed"
    assert settings.failure_mode_layer2 == "fail_closed"
    assert settings.failure_mode_outbound == "fail_closed"
    assert settings.sentinel_default_mode == "full"
    assert settings.sentinel_admin_key is None
    assert settings.policy_directory == "app/security/policies"
    assert settings.layer2_cache_ttl_seconds == 300.0
    assert settings.layer2_cache_maxsize == 1024
    assert settings.policy_cache_ttl_seconds == 300.0
    assert settings.policy_cache_maxsize == 1024
    assert settings.chat_completions_url == (
        "https://api.groq.com/openai/v1/chat/completions"
    )


def test_settings_env_overrides(monkeypatch) -> None:
    monkeypatch.setenv("INSPECT_RATE_LIMIT", "1000/minute")
    monkeypatch.setenv("CHAT_RATE_LIMIT", "20/minute")
    monkeypatch.setenv("POLICY_SCORE_THRESHOLD", "0.22")
    monkeypatch.setenv("MAX_REQUEST_BODY_BYTES", "1024")
    monkeypatch.setenv("LAYER1_TIMEOUT_SECONDS", "1.5")
    monkeypatch.setenv("LLM_TIMEOUT_SECONDS", "12")
    monkeypatch.setenv("CHROMA_PERSIST_DIRECTORY", "/tmp/chroma")
    monkeypatch.setenv("UPSTREAM_BASE_URL", "https://api.openai.com/v1/")
    monkeypatch.setenv("UPSTREAM_API_KEY", "override-upstream-key")
    monkeypatch.setenv("UPSTREAM_DEFAULT_MODEL", "gpt-4o-mini")
    monkeypatch.setenv("UPSTREAM_TIMEOUT_SECONDS", "9")
    monkeypatch.setenv("STREAM_SCAN_WINDOW_CHARS", "256")
    monkeypatch.setenv("FAILURE_MODE_LAYER1", "fail_open")
    monkeypatch.setenv("FAILURE_MODE_LAYER2", "fail_open")
    monkeypatch.setenv("FAILURE_MODE_OUTBOUND", "fail_open")
    monkeypatch.setenv("SENTINEL_DEFAULT_MODE", "fast")
    monkeypatch.setenv("SENTINEL_ADMIN_KEY", "override-admin-key")
    monkeypatch.setenv("POLICY_DIRECTORY", "/tmp/policies")
    monkeypatch.setenv("LAYER2_CACHE_TTL_SECONDS", "30")
    monkeypatch.setenv("LAYER2_CACHE_MAXSIZE", "16")
    monkeypatch.setenv("POLICY_CACHE_TTL_SECONDS", "45")
    monkeypatch.setenv("POLICY_CACHE_MAXSIZE", "32")
    settings = Settings(_env_file=None)

    assert settings.inspect_rate_limit == "1000/minute"
    assert settings.chat_rate_limit == "20/minute"
    assert settings.policy_score_threshold == 0.22
    assert settings.max_request_body_bytes == 1024
    assert settings.layer1_timeout_seconds == 1.5
    assert settings.llm_timeout_seconds == 12.0
    assert settings.chroma_persist_directory == "/tmp/chroma"
    assert settings.upstream_base_url == "https://api.openai.com/v1/"
    assert settings.resolved_upstream_api_key() == "override-upstream-key"
    assert settings.upstream_default_model == "gpt-4o-mini"
    assert settings.resolved_upstream_timeout_seconds == 9.0
    assert settings.stream_scan_window_chars == 256
    assert settings.failure_mode_for("layer1") == "fail_open"
    assert settings.failure_mode_for("layer2") == "fail_open"
    assert settings.failure_mode_for("outbound") == "fail_open"
    assert settings.sentinel_default_mode == "fast"
    assert settings.resolved_admin_key() == "override-admin-key"
    assert "override-admin-key" in settings.secret_values()
    assert settings.policy_directory == "/tmp/policies"
    assert settings.layer2_cache_ttl_seconds == 30.0
    assert settings.layer2_cache_maxsize == 16
    assert settings.policy_cache_ttl_seconds == 45.0
    assert settings.policy_cache_maxsize == 32
    assert settings.chat_completions_url == "https://api.openai.com/v1/chat/completions"


def test_api_keys_are_parsed_from_comma_separated_values(monkeypatch) -> None:
    monkeypatch.setenv("SENTINEL_API_KEYS", " alpha, beta , ,gamma ")
    settings = Settings(_env_file=None)
    assert settings.api_key_set == {"alpha", "beta", "gamma"}


def test_empty_api_keys_are_fail_closed(monkeypatch) -> None:
    monkeypatch.setenv("SENTINEL_API_KEYS", "  ,  ")
    monkeypatch.setenv("GROQ_API_KEY", "test-groq-key")
    settings = Settings(_env_file=None)
    assert settings.api_key_set == set()
    assert settings.config_ready() is False
    assert "SENTINEL_API_KEYS" in settings.missing_required_config()


def test_get_settings_reads_dummy_test_credentials() -> None:
    get_settings.cache_clear()
    settings = get_settings()
    assert "test-sentinel-key" in settings.api_key_set
    assert settings.groq_api_key is not None
    assert settings.resolved_upstream_api_key() == "test-upstream-key"
    assert settings.resolved_admin_key() == "test-admin-key"


def test_upstream_api_key_falls_back_to_groq(monkeypatch) -> None:
    monkeypatch.delenv("UPSTREAM_API_KEY", raising=False)
    monkeypatch.setenv("GROQ_API_KEY", "fallback-groq-key")
    settings = Settings(_env_file=None)
    assert settings.resolved_upstream_api_key() == "fallback-groq-key"
    assert "fallback-groq-key" in settings.secret_values()


def test_upstream_timeout_defaults_to_llm_timeout(monkeypatch) -> None:
    monkeypatch.delenv("UPSTREAM_TIMEOUT_SECONDS", raising=False)
    monkeypatch.setenv("LLM_TIMEOUT_SECONDS", "18")
    settings = Settings(_env_file=None)
    assert settings.resolved_upstream_timeout_seconds == 18.0
