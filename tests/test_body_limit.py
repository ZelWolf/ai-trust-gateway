from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.main import app


client = TestClient(app)


def test_oversized_request_body_returns_413() -> None:
    limit = get_settings().max_request_body_bytes
    oversized = "x" * (limit + 1)
    response = client.post(
        "/v1/inspect",
        content=oversized,
        headers={
            "Content-Type": "application/json",
            "X-API-Key": "test-sentinel-key",
        },
    )
    assert response.status_code == 413
