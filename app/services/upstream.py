import logging
from typing import Any

import httpx

from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)

_http_client: httpx.AsyncClient | None = None
_owns_client = False


class UpstreamError(Exception):
    """Raised when the upstream provider cannot be reached or times out."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def get_http_client() -> httpx.AsyncClient:
    if _http_client is None:
        raise RuntimeError("Upstream HTTP client has not been started.")
    return _http_client


def set_http_client(client: httpx.AsyncClient | None) -> None:
    """Replace the shared client. Used by tests with a mock transport."""
    global _http_client, _owns_client
    _http_client = client
    _owns_client = False


async def startup_http_client(settings: Settings | None = None) -> None:
    global _http_client, _owns_client
    if _http_client is not None:
        return
    runtime = settings or get_settings()
    _http_client = httpx.AsyncClient(timeout=runtime.resolved_upstream_timeout_seconds)
    _owns_client = True


async def shutdown_http_client() -> None:
    global _http_client, _owns_client
    if _http_client is not None and _owns_client:
        await _http_client.aclose()
    _http_client = None
    _owns_client = False


def build_upstream_headers(settings: Settings | None = None) -> dict[str, str]:
    runtime = settings or get_settings()
    headers = {"Content-Type": "application/json"}
    api_key = runtime.resolved_upstream_api_key()
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    return headers


def apply_model_selection(
    payload: dict[str, Any], settings: Settings | None = None
) -> dict[str, Any]:
    runtime = settings or get_settings()
    forwarded = dict(payload)
    model = forwarded.get("model")
    if not isinstance(model, str) or not model.strip():
        forwarded["model"] = runtime.upstream_default_model
    return forwarded


async def forward_chat_completion(
    payload: dict[str, Any],
    settings: Settings | None = None,
) -> httpx.Response:
    runtime = settings or get_settings()
    client = get_http_client()
    body = apply_model_selection(payload, runtime)
    try:
        response = await client.post(
            runtime.chat_completions_url,
            json=body,
            headers=build_upstream_headers(runtime),
        )
    except httpx.TimeoutException as exc:
        logger.warning("Upstream chat completion timed out")
        raise UpstreamError(504, "Upstream LLM call timed out.") from exc
    except httpx.HTTPError as exc:
        logger.warning("Upstream chat completion transport failed: %s", exc)
        raise UpstreamError(502, "Upstream LLM provider is unavailable.") from exc
    return response


async def open_chat_completion_stream(
    payload: dict[str, Any],
    settings: Settings | None = None,
) -> tuple[Any, httpx.Response]:
    """Open an upstream SSE stream and return the context manager plus response.

    Callers must validate ``response.status_code`` before reading body bytes and
    must exit the context manager when finished.
    """
    runtime = settings or get_settings()
    client = get_http_client()
    body = apply_model_selection(payload, runtime)
    body["stream"] = True
    stream_cm = client.stream(
        "POST",
        runtime.chat_completions_url,
        json=body,
        headers=build_upstream_headers(runtime),
    )
    try:
        response = await stream_cm.__aenter__()
    except httpx.TimeoutException as exc:
        logger.warning("Upstream streaming chat completion timed out")
        raise UpstreamError(504, "Upstream LLM call timed out.") from exc
    except httpx.HTTPError as exc:
        logger.warning("Upstream streaming transport failed: %s", exc)
        raise UpstreamError(502, "Upstream LLM provider is unavailable.") from exc
    return stream_cm, response
