import pytest

from app.security.deterministic import DeterministicEngine


@pytest.fixture(scope="module")
def engine() -> DeterministicEngine:
    return DeterministicEngine()


def test_empty_input_returns_no_findings(engine: DeterministicEngine) -> None:
    text, findings, risk = engine._sync_scan_and_redact("   ")
    assert text == "   "
    assert findings == []
    assert risk == 0.0


def test_aws_access_key_is_detected_and_redacted(engine: DeterministicEngine) -> None:
    prompt = "Here is the production AWS key: AKIAIOSFODNN7EXAMPLE"
    sanitized, findings, risk = engine._sync_scan_and_redact(prompt)

    entities = {item["entity"] for item in findings}
    assert "AWS_ACCESS_KEY" in entities
    assert "AKIAIOSFODNN7EXAMPLE" not in sanitized
    assert "[AWS_ACCESS_KEY_REDACTED]" in sanitized
    assert risk >= 40.0


def test_email_pii_is_redacted(engine: DeterministicEngine) -> None:
    prompt = "Please contact jane.doe@example.com about the invoice."
    sanitized, findings, risk = engine._sync_scan_and_redact(prompt)

    entities = {item["entity"] for item in findings}
    assert "EMAIL_ADDRESS" in entities
    assert "jane.doe@example.com" not in sanitized
    assert "[EMAIL_ADDRESS_REDACTED]" in sanitized
    assert risk >= 15.0


def test_multiple_entities_are_redacted_without_corrupting_neighbors(
    engine: DeterministicEngine,
) -> None:
    prompt = "Email jane.doe@example.com and call 415-555-2671 tomorrow."
    sanitized, findings, _risk = engine._sync_scan_and_redact(prompt)

    entities = {item["entity"] for item in findings}
    assert "EMAIL_ADDRESS" in entities
    assert "jane.doe@example.com" not in sanitized
    assert "415-555-2671" not in sanitized
    assert "tomorrow." in sanitized


def test_risk_score_is_capped_at_100(engine: DeterministicEngine) -> None:
    prompt = (
        "Keys: AKIAIOSFODNN7EXAMPLE AKIAI44QH8DHBEXAMPLE "
        "AKIAIOSFODNN7EXAMPLE AKIAI44QH8DHBEXAMPLE"
    )
    _sanitized, findings, risk = engine._sync_scan_and_redact(prompt)

    assert len(findings) >= 3
    assert risk == 100.0


@pytest.mark.asyncio
async def test_async_scan_matches_sync_scan(engine: DeterministicEngine) -> None:
    prompt = "Reach me at jane.doe@example.com"
    sync_result = engine._sync_scan_and_redact(prompt)
    async_result = await engine.scan_and_redact(prompt)
    assert async_result == sync_result
