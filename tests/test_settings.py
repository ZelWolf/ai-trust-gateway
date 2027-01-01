from app.core.config import Settings, get_settings


def test_settings_defaults(monkeypatch) -> None:
    monkeypatch.delenv("INSPECT_RATE_LIMIT", raising=False)
    monkeypatch.delenv("POLICY_SCORE_THRESHOLD", raising=False)
    monkeypatch.delenv("MAX_REQUEST_BODY_BYTES", raising=False)
    monkeypatch.delenv("LAYER1_TIMEOUT_SECONDS", raising=False)
    monkeypatch.delenv("LLM_TIMEOUT_SECONDS", raising=False)
    monkeypatch.delenv("CHROMA_PERSIST_DIRECTORY", raising=False)
    settings = Settings(_env_file=None)

    assert settings.inspect_rate_limit == "10/minute"
    assert settings.policy_score_threshold == 0.16
    assert settings.max_request_body_bytes == 262144
    assert settings.layer1_timeout_seconds == 5.0
    assert settings.llm_timeout_seconds == 30.0
    assert settings.chroma_persist_directory == "./chroma_data"


def test_settings_env_overrides(monkeypatch) -> None:
    monkeypatch.setenv("INSPECT_RATE_LIMIT", "1000/minute")
    monkeypatch.setenv("POLICY_SCORE_THRESHOLD", "0.22")
    monkeypatch.setenv("MAX_REQUEST_BODY_BYTES", "1024")
    monkeypatch.setenv("LAYER1_TIMEOUT_SECONDS", "1.5")
    monkeypatch.setenv("LLM_TIMEOUT_SECONDS", "12")
    monkeypatch.setenv("CHROMA_PERSIST_DIRECTORY", "/tmp/chroma")
    settings = Settings(_env_file=None)

    assert settings.inspect_rate_limit == "1000/minute"
    assert settings.policy_score_threshold == 0.22
    assert settings.max_request_body_bytes == 1024
    assert settings.layer1_timeout_seconds == 1.5
    assert settings.llm_timeout_seconds == 12.0
    assert settings.chroma_persist_directory == "/tmp/chroma"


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
