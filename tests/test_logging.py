import logging

from app.core.logging import JsonFormatter, RedactingFilter, redact_text


def test_redact_text_masks_configured_secrets_and_token_shapes() -> None:
    message = (
        "key=test-sentinel-key aws=AKIAIOSFODNN7EXAMPLE "
        "openai=sk-abcdefghijklmnopqrstuvwxyz bearer=Bearer abc.def.ghi"
    )
    redacted = redact_text(message, secrets=["test-sentinel-key"])
    assert "test-sentinel-key" not in redacted
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "sk-abcdefghijklmnopqrstuvwxyz" not in redacted
    assert "Bearer abc.def.ghi" not in redacted
    assert "[REDACTED]" in redacted


def test_json_formatter_emits_redacted_message() -> None:
    record = logging.LogRecord(
        name="sentinel",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="using api key test-sentinel-key",
        args=(),
        exc_info=None,
    )
    RedactingFilter(["test-sentinel-key"]).filter(record)
    rendered = JsonFormatter().format(record)
    assert "test-sentinel-key" not in rendered
    assert "[REDACTED]" in rendered
    assert '"level": "INFO"' in rendered
