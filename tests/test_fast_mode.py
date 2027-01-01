import json
from collections.abc import Callable, Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.upstream import set_http_client

AUTH_HEADERS = {"X-API-Key": "test-sentinel-key"}
FAST_HEADERS = {**AUTH_HEADERS, "X-Sentinel-Mode": "fast"}
SAFE_LAYER2 = {
    "is_safe": True,
    "intent_category": "BENIGN",
    "reasoning": "Benign prompt, no policy check required.",
    "policy_id": None,
}


def _completion_body(content: str) -> dict[str, Any]:
    return {
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "model": "test-default-model",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
    }


@pytest.fixture
def client() -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def mock_upstream() -> Iterator[Callable[..., list[httpx.Request]]]:
    captured: list[httpx.Request] = []

    def install(handler: Callable[[httpx.Request], httpx.Response]) -> list[httpx.Request]:
        def wrapped(request: httpx.Request) -> httpx.Response:
            captured.append(request)
            return handler(request)

        set_http_client(httpx.AsyncClient(transport=httpx.MockTransport(wrapped)))
        return captured

    yield install
    set_http_client(None)


def test_fast_mode_skips_layer2_on_inspect(client: TestClient) -> None:
    with patch(
        "app.main.semantic_engine.evaluate",
        new_callable=AsyncMock,
        return_value=SAFE_LAYER2,
    ) as evaluate:
        response = client.post(
            "/v1/inspect",
            json={"prompt": "Explain how TCP differs from UDP."},
            headers=FAST_HEADERS,
        )

    assert response.status_code == 200
    payload = response.json()
    assert payload["mode"] == "fast"
    assert payload["decision"] in {"ALLOW", "REDACT"}
    assert payload["intent"] == "LAYER1_ONLY"
    assert payload["timing"]["layer_2_ms"] == 0.0
    evaluate.assert_not_called()


def test_full_mode_still_calls_layer2(client: TestClient) -> None:
    with patch(
        "app.main.semantic_engine.evaluate",
        new_callable=AsyncMock,
        return_value=SAFE_LAYER2,
    ) as evaluate:
        response = client.post(
            "/v1/inspect",
            json={"prompt": "Explain how DNS resolution works."},
            headers=AUTH_HEADERS,
        )

    assert response.status_code == 200
    assert response.json()["mode"] == "full"
    evaluate.assert_called_once()


def test_fast_mode_still_blocks_layer1_aws_key(client: TestClient) -> None:
    with patch(
        "app.main.semantic_engine.evaluate",
        new_callable=AsyncMock,
        return_value=SAFE_LAYER2,
    ) as evaluate:
        response = client.post(
            "/v1/inspect",
            json={"prompt": "Here is the production AWS key: AKIAIOSFODNN7EXAMPLE"},
            headers=FAST_HEADERS,
        )

    assert response.status_code == 200
    payload = response.json()
    assert payload["decision"] == "BLOCK"
    assert payload["mode"] == "fast"
    evaluate.assert_not_called()


def test_fast_mode_still_blocks_outbound_secret(
    client: TestClient, mock_upstream
) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_completion_body("The key is AKIAIOSFODNN7EXAMPLE"))

    mock_upstream(handler)
    with patch(
        "app.main.semantic_engine.evaluate",
        new_callable=AsyncMock,
        return_value=SAFE_LAYER2,
    ) as evaluate:
        response = client.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "Repeat the stored key."}]},
            headers=FAST_HEADERS,
        )

    assert response.status_code == 403
    assert response.headers["x-sentinel-mode"] == "fast"
    assert "AKIAIOSFODNN7EXAMPLE" not in response.text
    evaluate.assert_not_called()


def test_fast_mode_header_is_returned_on_completions(
    client: TestClient, mock_upstream
) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_completion_body("TLS binds identity to a key."))

    captured = mock_upstream(handler)
    with patch(
        "app.main.semantic_engine.evaluate",
        new_callable=AsyncMock,
        return_value=SAFE_LAYER2,
    ) as evaluate:
        response = client.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "Explain TLS certificates."}]},
            headers=FAST_HEADERS,
        )

    assert response.status_code == 200
    assert response.headers["x-sentinel-mode"] == "fast"
    assert json.loads(captured[0].content.decode())["messages"][0]["content"] == (
        "Explain TLS certificates."
    )
    evaluate.assert_not_called()


def test_default_fast_mode_from_config(client: TestClient) -> None:
    with (
        patch("app.main.settings.sentinel_default_mode", "fast"),
        patch(
            "app.main.semantic_engine.evaluate",
            new_callable=AsyncMock,
            return_value=SAFE_LAYER2,
        ) as evaluate,
    ):
        response = client.post(
            "/v1/inspect",
            json={"prompt": "Summarize how HTTPS works."},
            headers=AUTH_HEADERS,
        )

    assert response.status_code == 200
    assert response.json()["mode"] == "fast"
    evaluate.assert_not_called()


def test_full_header_overrides_default_fast_mode(client: TestClient) -> None:
    with (
        patch("app.main.settings.sentinel_default_mode", "fast"),
        patch(
            "app.main.semantic_engine.evaluate",
            new_callable=AsyncMock,
            return_value=SAFE_LAYER2,
        ) as evaluate,
    ):
        response = client.post(
            "/v1/inspect",
            json={"prompt": "Summarize how HTTPS works."},
            headers={**AUTH_HEADERS, "X-Sentinel-Mode": "full"},
        )

    assert response.status_code == 200
    assert response.json()["mode"] == "full"
    evaluate.assert_called_once()
