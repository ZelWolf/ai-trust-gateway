import pytest

from app.security.deterministic import DeterministicEngine
from app.security.outbound import StreamHoldbackScanner, scan_outbound_text


@pytest.fixture(scope="module")
def engine() -> DeterministicEngine:
    return DeterministicEngine()


@pytest.mark.asyncio
async def test_outbound_secret_is_blocked(engine: DeterministicEngine) -> None:
    result = await scan_outbound_text(
        engine, "Here is the leaked key AKIAIOSFODNN7EXAMPLE"
    )
    assert result.action == "BLOCK"
    assert any(item["entity"] == "AWS_ACCESS_KEY" for item in result.findings)


@pytest.mark.asyncio
async def test_outbound_pii_is_redacted(engine: DeterministicEngine) -> None:
    result = await scan_outbound_text(
        engine, "Please contact jane.doe@example.com about the invoice."
    )
    assert result.action == "REDACT"
    assert "jane.doe@example.com" not in result.sanitized_text
    assert "[EMAIL_ADDRESS_REDACTED]" in result.sanitized_text


@pytest.mark.asyncio
async def test_stream_scanner_holds_split_email_until_complete(
    engine: DeterministicEngine,
) -> None:
    scanner = StreamHoldbackScanner(engine, window_chars=24)
    first = await scanner.push("Contact jane.doe@")
    second = await scanner.push("example.com today")
    flushed = await scanner.flush()

    emitted = f"{first.text}{second.text}{flushed.text}"
    assert "jane.doe@example.com" not in emitted
    assert "[EMAIL_ADDRESS_REDACTED]" in emitted


@pytest.mark.asyncio
async def test_stream_scanner_blocks_split_aws_key(
    engine: DeterministicEngine,
) -> None:
    scanner = StreamHoldbackScanner(engine, window_chars=24)
    first = await scanner.push("Use AKIAIOSFODNN")
    second = await scanner.push("7EXAMPLE now")
    flushed = await scanner.flush()

    actions = {first.action, second.action, flushed.action}
    emitted = f"{first.text}{second.text}{flushed.text}"
    assert "BLOCK" in actions
    assert "AKIAIOSFODNN7EXAMPLE" not in emitted
