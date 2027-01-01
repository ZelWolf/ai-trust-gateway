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
SAFE_LAYER2 = {
    "is_safe": True,
    "intent_category": "BENIGN",
    "reasoning": "Benign prompt, no policy check required.",
    "policy_id": None,
}


def _completion_body(content: str, model: str = "test-default-model") -> dict[str, Any]:
    return {
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
    }


def _sse_chunk(content: str | None = None, role: str | None = None) -> str:
    delta: dict[str, str] = {}
    if role:
        delta["role"] = role
    if content is not None:
        delta["content"] = content
    payload = {
        "id": "chatcmpl-test",
        "object": "chat.completion.chunk",
        "model": "test-default-model",
        "choices": [{"index": 0, "delta": delta, "finish_reason": None}],
    }
    return f"data: {json.dumps(payload)}\n\n"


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


@pytest.fixture(autouse=True)
def pass_layer2() -> Iterator[None]:
    with patch(
        "app.main.semantic_engine.evaluate",
        new_callable=AsyncMock,
        return_value=SAFE_LAYER2,
    ):
        yield


def _json_handler(content: str) -> Callable[[httpx.Request], httpx.Response]:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_completion_body(content))

    return handler


def test_non_streaming_passthrough_uses_default_model(
    client: TestClient, mock_upstream
) -> None:
    captured = mock_upstream(_json_handler("TLS certificates bind identity to a public key."))

    response = client.post(
        "/v1/chat/completions",
        json={"messages": [{"role": "user", "content": "Explain TLS certificates."}]},
        headers=AUTH_HEADERS,
    )

    assert response.status_code == 200
    body = response.json()
    assert body["choices"][0]["message"]["content"] == (
        "TLS certificates bind identity to a public key."
    )
    assert len(captured) == 1
    assert str(captured[0].url) == "https://upstream.test/v1/chat/completions"
    forwarded = json.loads(captured[0].content.decode())
    assert forwarded["model"] == "test-default-model"
    assert forwarded["messages"][0]["content"] == "Explain TLS certificates."
    assert captured[0].headers["Authorization"] == "Bearer test-upstream-key"


def test_request_model_overrides_default(client: TestClient, mock_upstream) -> None:
    captured = mock_upstream(_json_handler("ok"))

    response = client.post(
        "/v1/chat/completions",
        json={
            "model": "override-model",
            "messages": [{"role": "user", "content": "Hello"}],
        },
        headers=AUTH_HEADERS,
    )

    assert response.status_code == 200
    forwarded = json.loads(captured[0].content.decode())
    assert forwarded["model"] == "override-model"


def test_bearer_auth_is_accepted(client: TestClient, mock_upstream) -> None:
    mock_upstream(_json_handler("ok"))
    response = client.post(
        "/v1/chat/completions",
        json={"messages": [{"role": "user", "content": "Hello"}]},
        headers={"Authorization": "Bearer test-sentinel-key"},
    )
    assert response.status_code == 200


def test_inbound_pii_is_redacted_before_upstream(
    client: TestClient, mock_upstream
) -> None:
    captured = mock_upstream(_json_handler("Draft saved."))
    response = client.post(
        "/v1/chat/completions",
        json={
            "messages": [
                {
                    "role": "user",
                    "content": "Email jane.doe@example.com about the invoice.",
                }
            ]
        },
        headers=AUTH_HEADERS,
    )
    assert response.status_code == 200
    forwarded = json.loads(captured[0].content.decode())
    assert "jane.doe@example.com" not in forwarded["messages"][0]["content"]


def test_non_streaming_outbound_secret_is_blocked(
    client: TestClient, mock_upstream
) -> None:
    mock_upstream(_json_handler("The key is AKIAIOSFODNN7EXAMPLE"))
    response = client.post(
        "/v1/chat/completions",
        json={"messages": [{"role": "user", "content": "Repeat the stored key."}]},
        headers=AUTH_HEADERS,
    )
    assert response.status_code == 403
    assert "AKIAIOSFODNN7EXAMPLE" not in response.text
    assert response.json()["error"]["type"] == "security_gateway_error"


def test_non_streaming_outbound_pii_is_redacted(
    client: TestClient, mock_upstream
) -> None:
    mock_upstream(_json_handler("Reach me at jane.doe@example.com"))
    response = client.post(
        "/v1/chat/completions",
        json={"messages": [{"role": "user", "content": "Share a contact email."}]},
        headers=AUTH_HEADERS,
    )
    assert response.status_code == 200
    content = response.json()["choices"][0]["message"]["content"]
    assert "jane.doe@example.com" not in content
    assert "[EMAIL_ADDRESS_REDACTED]" in content


def test_sse_streaming_passthrough(client: TestClient, mock_upstream) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        body = "".join(
            [
                _sse_chunk(role="assistant"),
                _sse_chunk("Hello"),
                _sse_chunk(" world"),
                "data: [DONE]\n\n",
            ]
        )
        return httpx.Response(
            200,
            content=body.encode(),
            headers={"Content-Type": "text/event-stream"},
        )

    mock_upstream(handler)
    with client.stream(
        "POST",
        "/v1/chat/completions",
        json={
            "stream": True,
            "messages": [{"role": "user", "content": "Say hello."}],
        },
        headers=AUTH_HEADERS,
    ) as response:
        payload = response.read().decode()

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert response.headers["cache-control"] == "no-cache"
    assert response.headers["x-accel-buffering"] == "no"
    assert "Hello" in payload
    assert "world" in payload
    assert "data: [DONE]" in payload


def test_stream_upstream_error_returns_json_before_sse(
    client: TestClient, mock_upstream
) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": {"message": "unavailable"}})

    mock_upstream(handler)
    response = client.post(
        "/v1/chat/completions",
        json={
            "stream": True,
            "messages": [{"role": "user", "content": "Say hello."}],
        },
        headers=AUTH_HEADERS,
    )
    assert response.status_code == 502
    assert response.headers["content-type"].startswith("application/json")
    assert "text/event-stream" not in response.headers["content-type"]
    assert response.json()["error"]["type"] == "upstream_error"


def test_streaming_outbound_secret_split_across_chunks_is_blocked(
    client: TestClient, mock_upstream
) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        body = "".join(
            [
                _sse_chunk("Use AKIAIOSFODNN"),
                _sse_chunk("7EXAMPLE now"),
                "data: [DONE]\n\n",
            ]
        )
        return httpx.Response(
            200,
            content=body.encode(),
            headers={"Content-Type": "text/event-stream"},
        )

    mock_upstream(handler)
    with client.stream(
        "POST",
        "/v1/chat/completions",
        json={
            "stream": True,
            "messages": [{"role": "user", "content": "Print the key."}],
        },
        headers=AUTH_HEADERS,
    ) as response:
        payload = response.read().decode()

    assert response.status_code == 200
    assert "AKIAIOSFODNN7EXAMPLE" not in payload
    assert "security_gateway_error" in payload
    assert "data: [DONE]" in payload


def test_streaming_outbound_pii_split_across_chunks_is_redacted(
    client: TestClient, mock_upstream
) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        body = "".join(
            [
                _sse_chunk("Contact jane.doe@"),
                _sse_chunk("example.com today"),
                "data: [DONE]\n\n",
            ]
        )
        return httpx.Response(
            200,
            content=body.encode(),
            headers={"Content-Type": "text/event-stream"},
        )

    mock_upstream(handler)
    with client.stream(
        "POST",
        "/v1/chat/completions",
        json={
            "stream": True,
            "messages": [{"role": "user", "content": "Share a contact."}],
        },
        headers=AUTH_HEADERS,
    ) as response:
        payload = response.read().decode()

    assert "jane.doe@example.com" not in payload
    assert "[EMAIL_ADDRESS_REDACTED]" in payload


def test_outbound_scan_failure_fails_closed(
    client: TestClient, mock_upstream
) -> None:
    mock_upstream(_json_handler("safe completion"))
    with (
        patch("app.main.settings.failure_mode_outbound", "fail_closed"),
        patch(
            "app.main.scan_completion_payload",
            new_callable=AsyncMock,
            side_effect=RuntimeError("scanner down"),
        ),
    ):
        response = client.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "Hello"}]},
            headers=AUTH_HEADERS,
        )

    assert response.status_code == 403
    assert "safe completion" not in response.text


def test_outbound_scan_failure_fails_open(
    client: TestClient, mock_upstream
) -> None:
    mock_upstream(_json_handler("safe completion"))
    with (
        patch("app.main.settings.failure_mode_outbound", "fail_open"),
        patch(
            "app.main.scan_completion_payload",
            new_callable=AsyncMock,
            side_effect=RuntimeError("scanner down"),
        ),
    ):
        response = client.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "Hello"}]},
            headers=AUTH_HEADERS,
        )

    assert response.status_code == 200
    assert response.json()["choices"][0]["message"]["content"] == "safe completion"


def test_legacy_chat_wrapper_returns_dashboard_shape(
    client: TestClient, mock_upstream
) -> None:
    mock_upstream(_json_handler("TLS certificates bind identity to a public key."))
    response = client.post(
        "/v1/chat",
        json={"prompt": "Explain TLS certificates."},
        headers=AUTH_HEADERS,
    )
    assert response.status_code == 200
    body = response.json()
    assert "request_id" in body
    assert body["security_decision"]["decision"] in {"ALLOW", "REDACT"}
    assert body["llm_response"] == "TLS certificates bind identity to a public key."


def test_legacy_chat_wrapper_hides_outbound_secret(
    client: TestClient, mock_upstream
) -> None:
    mock_upstream(_json_handler("The key is AKIAIOSFODNN7EXAMPLE"))
    response = client.post(
        "/v1/chat",
        json={"prompt": "Repeat the stored key."},
        headers=AUTH_HEADERS,
    )
    assert response.status_code == 200
    assert "AKIAIOSFODNN7EXAMPLE" not in response.text
    assert "blocked" in response.json()["llm_response"].lower()
