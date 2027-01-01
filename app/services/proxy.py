import json
import logging
from collections.abc import AsyncIterator
from typing import Any

from fastapi import Request

from app.core.config import get_settings
from app.security.deterministic import DeterministicEngine, has_hard_block_findings
from app.security.outbound import (
    StreamHoldbackScanner,
    StreamRelease,
    scan_outbound_text,
)

logger = logging.getLogger(__name__)

SSE_HEADERS = {
    "Cache-Control": "no-cache",
    "X-Accel-Buffering": "no",
}


def openai_error_body(message: str, error_type: str) -> dict[str, Any]:
    return {"error": {"message": message, "type": error_type}}


def extract_text_parts(content: Any) -> list[str]:
    if isinstance(content, str):
        return [content]
    if isinstance(content, list):
        texts: list[str] = []
        for part in content:
            if isinstance(part, str):
                texts.append(part)
            elif isinstance(part, dict) and part.get("type") == "text":
                texts.append(str(part.get("text") or ""))
        return texts
    return []


def replace_text_content(content: Any, sanitized_parts: list[str]) -> Any:
    if isinstance(content, str):
        return sanitized_parts[0] if sanitized_parts else content
    if isinstance(content, list):
        rewritten: list[Any] = []
        part_index = 0
        for part in content:
            if isinstance(part, str):
                rewritten.append(
                    sanitized_parts[part_index]
                    if part_index < len(sanitized_parts)
                    else part
                )
                part_index += 1
            elif isinstance(part, dict) and part.get("type") == "text":
                updated = dict(part)
                if part_index < len(sanitized_parts):
                    updated["text"] = sanitized_parts[part_index]
                rewritten.append(updated)
                part_index += 1
            else:
                rewritten.append(part)
        return rewritten
    return content


async def sanitize_messages(
    engine: DeterministicEngine,
    messages: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Scan each message and return sanitized messages, findings, and hard-block flag."""
    sanitized_messages: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    blocked = False

    for message in messages:
        updated = dict(message)
        parts = extract_text_parts(message.get("content"))
        sanitized_parts: list[str] = []
        for part in parts:
            sanitized, findings, _risk = await engine.scan_and_redact(part)
            sanitized_parts.append(sanitized)
            all_findings.extend(findings)
            if has_hard_block_findings(findings):
                blocked = True
        if parts:
            updated["content"] = replace_text_content(
                message.get("content"), sanitized_parts
            )
        sanitized_messages.append(updated)

    return sanitized_messages, all_findings, blocked


def concatenated_message_text(messages: list[dict[str, Any]]) -> str:
    chunks: list[str] = []
    for message in messages:
        chunks.extend(extract_text_parts(message.get("content")))
    return "\n".join(chunk for chunk in chunks if chunk)


async def scan_completion_payload(
    engine: DeterministicEngine,
    payload: dict[str, Any],
) -> tuple[dict[str, Any] | None, str]:
    """Scan assistant content in a non-streaming completion.

    Returns ``(payload, action)``. Payload is ``None`` when the response is blocked.
    """
    scanned = dict(payload)
    choices = list(scanned.get("choices") or [])
    overall = "ALLOW"

    for index, choice in enumerate(choices):
        if not isinstance(choice, dict):
            continue
        updated_choice = dict(choice)
        message = dict(updated_choice.get("message") or {})
        content = message.get("content")
        if not isinstance(content, str) or not content:
            choices[index] = updated_choice
            continue
        result = await scan_outbound_text(engine, content)
        if result.action == "BLOCK":
            return None, "BLOCK"
        if result.action == "REDACT":
            overall = "REDACT"
            message["content"] = result.sanitized_text
            updated_choice["message"] = message
        choices[index] = updated_choice

    scanned["choices"] = choices
    return scanned, overall


def _sse_data(payload: dict[str, Any] | str) -> str:
    if isinstance(payload, str):
        return f"data: {payload}\n\n"
    return f"data: {json.dumps(payload, ensure_ascii=True)}\n\n"


def _delta_content(event: dict[str, Any]) -> str:
    choices = event.get("choices") or []
    if not choices or not isinstance(choices[0], dict):
        return ""
    delta = choices[0].get("delta") or {}
    content = delta.get("content")
    return content if isinstance(content, str) else ""


def _with_delta_content(event: dict[str, Any], content: str) -> dict[str, Any]:
    rewritten = dict(event)
    choices = list(rewritten.get("choices") or [])
    if not choices:
        rewritten["choices"] = [{"index": 0, "delta": {"content": content}}]
        return rewritten
    first = dict(choices[0])
    delta = dict(first.get("delta") or {})
    delta["content"] = content
    first["delta"] = delta
    choices[0] = first
    rewritten["choices"] = choices
    return rewritten


async def iter_scanned_sse(
    request: Request,
    upstream_response: Any,
    engine: DeterministicEngine,
) -> AsyncIterator[str]:
    """Rewrite an upstream SSE stream after Layer 1 holdback scanning."""
    settings = get_settings()
    scanner = StreamHoldbackScanner(engine)
    template: dict[str, Any] = {
        "id": "chatcmpl-sentinel",
        "object": "chat.completion.chunk",
        "choices": [{"index": 0, "delta": {}, "finish_reason": None}],
    }

    async def emit_text(text: str) -> AsyncIterator[str]:
        if text:
            yield _sse_data(_with_delta_content(template, text))

    try:
        async for line in upstream_response.aiter_lines():
            if await request.is_disconnected():
                logger.info("Client disconnected during streamed completion")
                return

            if not line:
                continue
            if not line.startswith("data:"):
                continue

            data = line[5:].strip()
            if data == "[DONE]":
                flushed = await _flush_or_fail_open(scanner, settings)
                if flushed is None:
                    yield _sse_data(
                        openai_error_body(
                            "Outbound response scan failed.",
                            "security_gateway_error",
                        )
                    )
                    yield _sse_data("[DONE]")
                    return
                if flushed.action == "BLOCK":
                    yield _sse_data(
                        openai_error_body(
                            "Blocked at Layer 1: Infrastructure secret or credential leak detected in model output.",
                            "security_gateway_error",
                        )
                    )
                    yield _sse_data("[DONE]")
                    return
                async for chunk in emit_text(flushed.text):
                    yield chunk
                yield _sse_data("[DONE]")
                return

            try:
                event = json.loads(data)
            except json.JSONDecodeError:
                logger.warning("Skipping malformed upstream SSE event")
                continue

            if isinstance(event, dict):
                template = {
                    "id": event.get("id", template["id"]),
                    "object": event.get("object", "chat.completion.chunk"),
                    "created": event.get("created"),
                    "model": event.get("model"),
                    "choices": event.get("choices")
                    or [{"index": 0, "delta": {}, "finish_reason": None}],
                }
                delta = _delta_content(event)
                if not delta:
                    yield _sse_data(event)
                    continue
                try:
                    release = await scanner.push(delta)
                except Exception:
                    if settings.failure_mode_for("outbound") == "fail_open":
                        logger.warning("Outbound stream scan failed; failing open")
                        remaining = scanner.remaining_text
                        scanner.clear()
                        async for chunk in emit_text(remaining):
                            yield chunk
                        continue
                    logger.warning("Outbound stream scan failed; failing closed")
                    yield _sse_data(
                        openai_error_body(
                            "Outbound response scan failed.",
                            "security_gateway_error",
                        )
                    )
                    yield _sse_data("[DONE]")
                    return

                if release.action == "BLOCK":
                    yield _sse_data(
                        openai_error_body(
                            "Blocked at Layer 1: Infrastructure secret or credential leak detected in model output.",
                            "security_gateway_error",
                        )
                    )
                    yield _sse_data("[DONE]")
                    return
                async for chunk in emit_text(release.text):
                    yield chunk

        flushed = await _flush_or_fail_open(scanner, settings)
        if flushed is None:
            yield _sse_data(
                openai_error_body(
                    "Outbound response scan failed.",
                    "security_gateway_error",
                )
            )
            yield _sse_data("[DONE]")
            return
        if flushed.action == "BLOCK":
            yield _sse_data(
                openai_error_body(
                    "Blocked at Layer 1: Infrastructure secret or credential leak detected in model output.",
                    "security_gateway_error",
                )
            )
            yield _sse_data("[DONE]")
            return
        async for chunk in emit_text(flushed.text):
            yield chunk
        yield _sse_data("[DONE]")
    except Exception:
        logger.warning("Streamed completion terminated unexpectedly")
        if settings.failure_mode_for("outbound") == "fail_closed":
            yield _sse_data(
                openai_error_body(
                    "Outbound response scan failed.",
                    "security_gateway_error",
                )
            )
        yield _sse_data("[DONE]")


async def _flush_or_fail_open(scanner: StreamHoldbackScanner, settings: Any):
    try:
        return await scanner.flush()
    except Exception:
        if settings.failure_mode_for("outbound") == "fail_open":
            logger.warning("Outbound stream flush failed; failing open")
            remaining = scanner.remaining_text
            scanner.clear()
            return StreamRelease(action="ALLOW", text=remaining)
        logger.warning("Outbound stream flush failed; failing closed")
        return None
