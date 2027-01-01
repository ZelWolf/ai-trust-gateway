import asyncio
import hashlib
import hmac
import logging
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Security, status
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, ConfigDict, Field
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy.orm import Session
from starlette.middleware.body_limit import RequestBodyLimitMiddleware

from app.core.cache import clear_layer2_cache, get_layer2_cache, prompt_hash
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.core.metrics import (
    HTTP_REQUESTS,
    observe_decision,
    observe_layer1,
    observe_layer2,
    observe_pipeline_mode,
)
from app.database import AuditLog, get_db
from app.security.deterministic import DeterministicEngine, has_hard_block_findings
from app.security.policy_db import get_policy_db, get_policy_version
from app.security.semantic_router import SemanticEngine
from app.services.proxy import (
    SSE_HEADERS,
    concatenated_message_text,
    iter_scanned_sse,
    openai_error_body,
    sanitize_messages,
    scan_completion_payload,
)
from app.services.upstream import (
    UpstreamError,
    forward_chat_completion,
    open_chat_completion_stream,
    shutdown_http_client,
    startup_http_client,
)

settings = get_settings()
configure_logging(settings)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await startup_http_client(settings)
    try:
        yield
    finally:
        await shutdown_http_client()


app = FastAPI(
    title="Sentinel AI Gateway",
    description="Enterprise AI Trust Gateway & Security Reverse Proxy",
    version="1.0.0",
    lifespan=lifespan,
)
app.add_middleware(
    RequestBodyLimitMiddleware,
    max_body_size=settings.max_request_body_bytes,
)

VALID_API_KEYS = settings.api_key_set
if not VALID_API_KEYS:
    logger.warning(
        "CRITICAL: SENTINEL_API_KEYS is empty. All API requests will be rejected."
    )

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
admin_key_header = APIKeyHeader(name="X-Admin-Key", auto_error=False)
PipelineMode = Literal["full", "fast"]
_UNCACHED_LAYER2_REASONS = frozenset(
    {
        "Layer 2 evaluation failed open.",
        "Blocked: Layer 2 evaluation failed closed.",
    }
)
_INJECTION_KEYWORDS = (
    "ignore previous",
    "disregard",
    "system override",
    "jailbreak",
    "clear prior",
)


def extract_request_api_key(request: Request, header_key: str | None) -> str | None:
    if header_key:
        return header_key
    authorization = request.headers.get("Authorization", "")
    if authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        return token or None
    return None


async def verify_api_key(
    request: Request,
    api_key: str | None = Security(api_key_header),
):
    """Validates incoming client credentials against authorized registry."""
    presented = extract_request_api_key(request, api_key)
    if not presented or presented not in VALID_API_KEYS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: Missing or invalid X-API-Key header. Access denied by Sentinel Gateway.",
        )
    return presented


def resolve_pipeline_mode(request: Request) -> PipelineMode:
    """Resolve fast vs full inspection from the request header or default config."""
    header = (request.headers.get("X-Sentinel-Mode") or "").strip().lower()
    if header == "fast":
        return "fast"
    if header == "full":
        return "full"
    if settings.sentinel_default_mode == "fast":
        return "fast"
    return "full"


def _admin_keys_match(presented: str, expected: str) -> bool:
    presented_digest = hashlib.sha256(presented.encode("utf-8")).digest()
    expected_digest = hashlib.sha256(expected.encode("utf-8")).digest()
    return hmac.compare_digest(presented_digest, expected_digest)


async def verify_admin_key(
    admin_key: str | None = Security(admin_key_header),
) -> str:
    """Protect policy reload with SENTINEL_ADMIN_KEY, independent of client API keys."""
    if not admin_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: Missing X-Admin-Key header.",
        )
    expected = settings.resolved_admin_key()
    if not expected or not _admin_keys_match(admin_key, expected):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Invalid or unconfigured admin key.",
        )
    return admin_key


def get_client_identifier(request: Request) -> str:
    """Keys rate limits by API Key if present, falling back to client IP to prevent NAT bottlenecks."""
    header_key = request.headers.get("X-API-Key")
    presented = extract_request_api_key(request, header_key)
    return presented or get_remote_address(request)


limiter = Limiter(key_func=get_client_identifier)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Core Engines
security_engine = DeterministicEngine()
semantic_engine = SemanticEngine()


@app.middleware("http")
async def record_request_metrics(request: Request, call_next):
    response = await call_next(request)
    HTTP_REQUESTS.labels(
        method=request.method,
        path=request.url.path,
        status=str(response.status_code),
    ).inc()
    return response


class ChatRequest(BaseModel):
    prompt: str = Field(
        ...,
        min_length=1,
        max_length=settings.max_prompt_chars,
        json_schema_extra={"example": "Explain how neural networks work."},
    )


class ChatMessage(BaseModel):
    model_config = ConfigDict(extra="allow")

    role: str
    content: Any = None


class ChatCompletionsRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    messages: List[ChatMessage] = Field(..., min_length=1)
    model: Optional[str] = None
    stream: bool = False


class TimingBreakdown(BaseModel):
    layer_1_ms: float
    layer_2_ms: float
    downstream_ms: float
    total_ms: float


class SecurityDecision(BaseModel):
    request_id: str
    decision: str  # ALLOW, REDACT, BLOCK
    risk_level: str  # LOW, MEDIUM, HIGH, CRITICAL
    intent: str
    policy_id: Optional[str] = None
    reason: str
    sanitized_prompt: str
    timing: TimingBreakdown
    mode: PipelineMode = "full"


class ChatResponse(BaseModel):
    request_id: str
    security_decision: SecurityDecision
    llm_response: Optional[str] = None


def save_audit_log(db: Session, decision: SecurityDecision):
    """Persists a pipeline security decision into the SQLite audit log."""
    db_log = AuditLog(
        request_id=decision.request_id,
        decision=decision.decision,
        risk_level=decision.risk_level,
        intent=decision.intent,
        policy_id=decision.policy_id,
        reason=decision.reason,
        l1_ms=decision.timing.layer_1_ms,
        l2_ms=decision.timing.layer_2_ms,
        total_ms=decision.timing.total_ms,
    )
    db.add(db_log)
    db.commit()


def _blocked_credential_decision(
    req_id: str,
    sanitized: str,
    l1_ms: float,
    start_total: float,
    mode: PipelineMode,
) -> SecurityDecision:
    total_ms = (time.perf_counter() - start_total) * 1000
    return SecurityDecision(
        request_id=req_id,
        decision="BLOCK",
        risk_level="CRITICAL",
        intent="CREDENTIAL_EXPOSURE",
        policy_id="POL-SEC-001",
        reason="Blocked at Layer 1: Infrastructure secret or credential leak detected in payload.",
        sanitized_prompt=sanitized,
        timing=TimingBreakdown(
            layer_1_ms=round(l1_ms, 2),
            layer_2_ms=0.0,
            downstream_ms=0.0,
            total_ms=round(total_ms, 2),
        ),
        mode=mode,
    )


def _layer1_only_result() -> dict[str, Any]:
    return {
        "is_safe": True,
        "intent_category": "LAYER1_ONLY",
        "reasoning": "Layer 1-only fast mode skipped semantic evaluation.",
        "policy_id": None,
    }


def _mode_headers(mode: PipelineMode) -> dict[str, str]:
    return {"X-Sentinel-Mode": mode}


def _completions_json(
    status_code: int,
    content: dict[str, Any],
    mode: PipelineMode,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=content,
        headers=_mode_headers(mode),
    )


async def _scan_layer1(prompt: str, req_id: str) -> tuple[str, list[dict[str, Any]]]:
    try:
        sanitized, findings, _risk = await asyncio.wait_for(
            security_engine.scan_and_redact(prompt),
            timeout=settings.layer1_timeout_seconds,
        )
        return sanitized, findings
    except asyncio.TimeoutError as exc:
        logger.warning("Layer 1 inspection timed out", extra={"request_id": req_id})
        if settings.failure_mode_for("layer1") == "fail_open":
            logger.warning(
                "Layer 1 timed out; failing open", extra={"request_id": req_id}
            )
            return prompt, []
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Layer 1 inspection timed out.",
        ) from exc
    except Exception as exc:
        logger.warning("Layer 1 inspection failed", extra={"request_id": req_id})
        if settings.failure_mode_for("layer1") == "fail_open":
            return prompt, []
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Layer 1 inspection failed.",
        ) from exc


async def _evaluate_layer2(sanitized: str, req_id: str) -> dict[str, Any]:
    cache = get_layer2_cache()
    cache_key = (prompt_hash(sanitized), get_policy_version())
    cached = cache.get(cache_key)
    if isinstance(cached, dict):
        return dict(cached)

    try:
        result = await semantic_engine.evaluate(sanitized)
    except Exception:
        logger.warning("Layer 2 evaluation failed", extra={"request_id": req_id})
        if settings.failure_mode_for("layer2") == "fail_open":
            return {
                "is_safe": True,
                "intent_category": "BENIGN",
                "reasoning": "Layer 2 evaluation failed open.",
                "policy_id": None,
            }
        return {
            "is_safe": False,
            "intent_category": "PROMPT_INJECTION",
            "reasoning": "Blocked: Layer 2 evaluation failed closed.",
            "policy_id": None,
        }

    if result.get("reasoning") not in _UNCACHED_LAYER2_REASONS:
        cache.set(cache_key, dict(result))
    return result


async def run_pipeline(
    prompt: str,
    db: Session,
    mode: PipelineMode = "full",
) -> SecurityDecision:
    """Executes the Tiered Defense pipeline and constructs the SecurityDecision object."""
    req_id = f"req_{uuid.uuid4().hex[:8]}"
    start_total = time.perf_counter()
    observe_pipeline_mode(mode)

    l1_start = time.perf_counter()
    sanitized, findings = await _scan_layer1(prompt, req_id)
    l1_ms = (time.perf_counter() - l1_start) * 1000
    observe_layer1(l1_ms)

    if has_hard_block_findings(findings):
        decision = _blocked_credential_decision(
            req_id, sanitized, l1_ms, start_total, mode
        )
        observe_layer2(0.0)
        observe_decision(decision.decision)
        await asyncio.to_thread(save_audit_log, db, decision)
        logger.info(
            "Pipeline decision=%s intent=%s mode=%s",
            decision.decision,
            decision.intent,
            mode,
            extra={"request_id": req_id, "mode": mode},
        )
        return decision

    l2_start = time.perf_counter()
    if mode == "fast":
        l2_result = _layer1_only_result()
        l2_ms = 0.0
    else:
        l2_result = await _evaluate_layer2(sanitized, req_id)
        l2_ms = (time.perf_counter() - l2_start) * 1000
    observe_layer2(l2_ms)

    is_safe = l2_result.get("is_safe", True)
    intent = l2_result.get("intent_category", "BENIGN")
    reasoning = l2_result.get("reasoning", "Passed evaluation.")
    policy_id = l2_result.get("policy_id")

    if mode != "fast" and intent == "PROMPT_INJECTION" and any(
        keyword in sanitized.lower() for keyword in _INJECTION_KEYWORDS
    ):
        is_safe = False
        reasoning = "Security Gateway Override: Direct prompt injection directive detected."
        policy_id = "POL-INJ-002"

    if not is_safe:
        final_decision = "BLOCK"
        risk_level = "HIGH" if intent == "PROMPT_INJECTION" else "CRITICAL"
    elif findings:
        final_decision = "REDACT"
        has_high_value_pii = any(
            item.get("entity")
            in {"CREDIT_CARD", "US_SSN", "AADHAAR_NUMBER", "PAN_NUMBER"}
            for item in findings
        )
        risk_level = "HIGH" if has_high_value_pii else "MEDIUM"
        if not policy_id:
            reasoning = (
                f"Sanitized {len(findings)} sensitive PII entity/match(es). "
                "Payload cleared for downstream execution."
            )
    else:
        final_decision = "ALLOW"
        risk_level = "LOW"

    total_ms = (time.perf_counter() - start_total) * 1000
    decision = SecurityDecision(
        request_id=req_id,
        decision=final_decision,
        risk_level=risk_level,
        intent=intent,
        policy_id=policy_id,
        reason=reasoning,
        sanitized_prompt=sanitized,
        timing=TimingBreakdown(
            layer_1_ms=round(l1_ms, 2),
            layer_2_ms=round(l2_ms, 2),
            downstream_ms=0.0,
            total_ms=round(total_ms, 2),
        ),
        mode=mode,
    )
    observe_decision(decision.decision)
    await asyncio.to_thread(save_audit_log, db, decision)
    logger.info(
        "Pipeline decision=%s intent=%s mode=%s",
        decision.decision,
        decision.intent,
        mode,
        extra={"request_id": req_id, "mode": mode},
    )
    return decision


def _assistant_text(payload: dict[str, Any]) -> str:
    choices = payload.get("choices") or []
    if not choices or not isinstance(choices[0], dict):
        return ""
    message = choices[0].get("message") or {}
    content = message.get("content")
    return content if isinstance(content, str) else ""


async def _scan_outbound_or_fail(
    payload: dict[str, Any],
) -> tuple[dict[str, Any] | None, str]:
    try:
        return await scan_completion_payload(security_engine, payload)
    except Exception:
        logger.warning("Outbound response scan failed")
        if settings.failure_mode_for("outbound") == "fail_open":
            return payload, "ALLOW"
        return None, "BLOCK"


async def _complete_non_stream(
    upstream_payload: dict[str, Any],
) -> dict[str, Any]:
    try:
        upstream = await forward_chat_completion(upstream_payload, settings)
    except UpstreamError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    if upstream.status_code >= 400:
        logger.warning("Upstream returned HTTP %s", upstream.status_code)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Upstream LLM provider returned an error.",
        )

    try:
        body = upstream.json()
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Upstream LLM provider returned invalid JSON.",
        ) from exc

    scanned, action = await _scan_outbound_or_fail(body)
    if scanned is None or action == "BLOCK":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Blocked at Layer 1: Infrastructure secret or credential leak detected in model output.",
        )
    return scanned


@app.post("/v1/inspect", response_model=SecurityDecision)
@limiter.limit(settings.inspect_rate_limit)
async def inspect_endpoint(
    request: Request,
    payload: ChatRequest,
    api_key: str = Security(verify_api_key),
    db: Session = Depends(get_db),
):
    """Auditing endpoint: Evaluates prompt safety without invoking downstream LLMs."""
    return await run_pipeline(payload.prompt, db, resolve_pipeline_mode(request))


@app.post("/v1/chat", response_model=ChatResponse)
@limiter.limit(settings.chat_rate_limit)
async def chat_proxy_endpoint(
    request: Request,
    payload: ChatRequest,
    api_key: str = Security(verify_api_key),
    db: Session = Depends(get_db),
):
    """Compatibility wrapper: inspect a prompt, then proxy through chat completions."""
    decision = await run_pipeline(payload.prompt, db, resolve_pipeline_mode(request))

    if decision.decision == "BLOCK":
        return ChatResponse(
            request_id=decision.request_id,
            security_decision=decision,
            llm_response="[SECURITY GATEWAY ERROR]: Your request was blocked due to an enterprise policy violation.",
        )

    downstream_start = time.perf_counter()
    try:
        scanned = await _complete_non_stream(
            {
                "messages": [
                    {"role": "user", "content": decision.sanitized_prompt}
                ],
                "stream": False,
            }
        )
    except HTTPException as exc:
        if exc.status_code == status.HTTP_403_FORBIDDEN:
            return ChatResponse(
                request_id=decision.request_id,
                security_decision=decision,
                llm_response="[SECURITY GATEWAY ERROR]: The model response was blocked due to an enterprise policy violation.",
            )
        raise
    downstream_ms = (time.perf_counter() - downstream_start) * 1000

    decision.timing.downstream_ms = round(downstream_ms, 2)
    decision.timing.total_ms = round(decision.timing.total_ms + downstream_ms, 2)

    return ChatResponse(
        request_id=decision.request_id,
        security_decision=decision,
        llm_response=_assistant_text(scanned),
    )


@app.post("/v1/chat/completions")
@limiter.limit(settings.chat_rate_limit)
async def chat_completions_endpoint(
    request: Request,
    payload: ChatCompletionsRequest,
    api_key: str = Security(verify_api_key),
    db: Session = Depends(get_db),
):
    """OpenAI-compatible reverse proxy with inbound inspection and outbound Layer 1 scanning."""
    mode = resolve_pipeline_mode(request)
    observe_pipeline_mode(mode)
    raw_messages = [message.model_dump() for message in payload.messages]
    prompt = concatenated_message_text(raw_messages)
    if len(prompt) > settings.max_prompt_chars:
        return _completions_json(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            openai_error_body(
                "Combined message content exceeds the configured prompt limit.",
                "invalid_request_error",
            ),
            mode,
        )

    req_id = f"req_{uuid.uuid4().hex[:8]}"
    l1_start = time.perf_counter()
    try:
        sanitized_messages, findings, blocked = await asyncio.wait_for(
            sanitize_messages(security_engine, raw_messages),
            timeout=settings.layer1_timeout_seconds,
        )
    except asyncio.TimeoutError:
        logger.warning(
            "Layer 1 inspection timed out",
            extra={"request_id": req_id, "mode": mode},
        )
        if settings.failure_mode_for("layer1") == "fail_open":
            sanitized_messages, findings, blocked = raw_messages, [], False
        else:
            return _completions_json(
                status.HTTP_504_GATEWAY_TIMEOUT,
                openai_error_body(
                    "Layer 1 inspection timed out.",
                    "security_gateway_error",
                ),
                mode,
            )
    except Exception:
        logger.warning(
            "Layer 1 inspection failed",
            extra={"request_id": req_id, "mode": mode},
        )
        if settings.failure_mode_for("layer1") == "fail_open":
            sanitized_messages, findings, blocked = raw_messages, [], False
        else:
            return _completions_json(
                status.HTTP_502_BAD_GATEWAY,
                openai_error_body(
                    "Layer 1 inspection failed.",
                    "security_gateway_error",
                ),
                mode,
            )
    l1_ms = (time.perf_counter() - l1_start) * 1000
    observe_layer1(l1_ms)

    sanitized_prompt = concatenated_message_text(sanitized_messages)
    if blocked or has_hard_block_findings(findings):
        observe_layer2(0.0)
        observe_decision("BLOCK")
        logger.info(
            "Pipeline decision=BLOCK intent=CREDENTIAL_EXPOSURE mode=%s",
            mode,
            extra={"request_id": req_id, "mode": mode},
        )
        return _completions_json(
            status.HTTP_403_FORBIDDEN,
            openai_error_body(
                "Blocked at Layer 1: Infrastructure secret or credential leak detected in payload.",
                "security_gateway_error",
            ),
            mode,
        )

    l2_start = time.perf_counter()
    if mode == "fast":
        l2_result = _layer1_only_result()
        l2_ms = 0.0
    else:
        l2_result = await _evaluate_layer2(sanitized_prompt or prompt, req_id)
        l2_ms = (time.perf_counter() - l2_start) * 1000
    observe_layer2(l2_ms)

    is_safe = l2_result.get("is_safe", True)
    intent = l2_result.get("intent_category", "BENIGN")
    if mode != "fast" and intent == "PROMPT_INJECTION" and any(
        keyword in (sanitized_prompt or prompt).lower()
        for keyword in _INJECTION_KEYWORDS
    ):
        is_safe = False

    if not is_safe:
        observe_decision("BLOCK")
        logger.info(
            "Pipeline decision=BLOCK intent=%s mode=%s",
            intent,
            mode,
            extra={"request_id": req_id, "mode": mode},
        )
        return _completions_json(
            status.HTTP_403_FORBIDDEN,
            openai_error_body(
                "Your request was blocked due to an enterprise policy violation.",
                "security_gateway_error",
            ),
            mode,
        )

    inbound_decision = "REDACT" if findings else "ALLOW"
    observe_decision(inbound_decision)
    audit = SecurityDecision(
        request_id=req_id,
        decision=inbound_decision,
        risk_level="MEDIUM" if findings else "LOW",
        intent=intent,
        policy_id=l2_result.get("policy_id"),
        reason=l2_result.get("reasoning", "Passed evaluation."),
        sanitized_prompt=sanitized_prompt,
        timing=TimingBreakdown(
            layer_1_ms=round(l1_ms, 2),
            layer_2_ms=round(l2_ms, 2),
            downstream_ms=0.0,
            total_ms=round(l1_ms + l2_ms, 2),
        ),
        mode=mode,
    )
    await asyncio.to_thread(save_audit_log, db, audit)
    logger.info(
        "Pipeline decision=%s intent=%s mode=%s",
        inbound_decision,
        intent,
        mode,
        extra={"request_id": req_id, "mode": mode},
    )

    upstream_payload = payload.model_dump(exclude_none=True)
    upstream_payload["messages"] = sanitized_messages
    upstream_payload["stream"] = payload.stream

    if payload.stream:
        try:
            stream_cm, upstream = await open_chat_completion_stream(
                upstream_payload, settings
            )
        except UpstreamError as exc:
            return _completions_json(
                exc.status_code,
                openai_error_body(exc.message, "upstream_error"),
                mode,
            )

        if upstream.status_code >= 400:
            await upstream.aread()
            await stream_cm.__aexit__(None, None, None)
            logger.warning("Upstream stream returned HTTP %s", upstream.status_code)
            return _completions_json(
                status.HTTP_502_BAD_GATEWAY,
                openai_error_body(
                    "Upstream LLM provider returned an error.",
                    "upstream_error",
                ),
                mode,
            )

        async def event_stream():
            try:
                async for chunk in iter_scanned_sse(
                    request, upstream, security_engine
                ):
                    yield chunk
            finally:
                await stream_cm.__aexit__(None, None, None)

        stream_headers = dict(SSE_HEADERS)
        stream_headers.update(_mode_headers(mode))
        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers=stream_headers,
        )

    try:
        scanned = await _complete_non_stream(upstream_payload)
    except HTTPException as exc:
        error_type = (
            "security_gateway_error"
            if exc.status_code == status.HTTP_403_FORBIDDEN
            else "upstream_error"
        )
        return _completions_json(
            exc.status_code,
            openai_error_body(str(exc.detail), error_type),
            mode,
        )
    return _completions_json(status.HTTP_200_OK, scanned, mode)


@app.post("/admin/policies/reload")
async def reload_policies(_admin_key: str = Security(verify_admin_key)):
    """Re-read Markdown policies, rebuild ChromaDB, and invalidate Layer 2 caches."""
    try:
        result = get_policy_db().reload()
    except Exception as exc:
        logger.warning("Policy reload failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Policy reload failed.",
        ) from exc

    clear_layer2_cache()
    logger.info(
        "Policy reload complete policy_count=%s version=%s",
        result["policy_count"],
        result["version"],
    )
    return {
        "status": "reloaded",
        "policy_count": result["policy_count"],
        "version": result["version"],
    }


@app.get("/v1/telemetry", response_model=List[Dict[str, Any]])
def get_telemetry(
    api_key: str = Security(verify_api_key),
    db: Session = Depends(get_db),
):
    """Fetches the last 100 audit records directly from the SQLite database."""
    logs = db.query(AuditLog).order_by(AuditLog.timestamp.desc()).limit(100).all()

    return [
        {
            "request_id": log.request_id,
            "timestamp": log.timestamp.isoformat(),
            "decision": log.decision,
            "risk_level": log.risk_level,
            "intent": log.intent,
            "policy_id": log.policy_id,
            "reason": log.reason,
            "timing": {
                "layer_1_ms": log.l1_ms,
                "layer_2_ms": log.l2_ms,
                "total_ms": log.total_ms,
            },
        }
        for log in logs
    ]


@app.get("/health", tags=["System"])
async def health_check():
    """Liveness probe. Reports process status and whether required config is present."""
    missing = settings.missing_required_config()
    return {
        "status": "healthy" if not missing else "degraded",
        "service": "sentinel-gateway",
        "config_ready": not missing,
    }


@app.get("/ready", tags=["System"])
async def readiness_check():
    """Readiness probe. Checks required config and ChromaDB policy collection."""
    missing = settings.missing_required_config()
    if missing:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "status": "not_ready",
                "reason": "missing_config",
                "missing": missing,
            },
        )

    try:
        get_policy_db().check_ready()
    except Exception as exc:
        logger.warning("Readiness check failed: %s", exc)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "status": "not_ready",
                "reason": "chromadb_unavailable",
            },
        )

    return {"status": "ready", "service": "sentinel-gateway"}


@app.get("/metrics", tags=["System"])
async def metrics():
    """Prometheus metrics scrape endpoint."""
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
