import asyncio
import logging
import time
import uuid
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Security, status
from fastapi.responses import JSONResponse, Response
from fastapi.security import APIKeyHeader
from starlette.middleware.body_limit import RequestBodyLimitMiddleware
from langchain_core.messages import HumanMessage
from langchain_groq import ChatGroq
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import configure_logging
from app.core.metrics import (
    HTTP_REQUESTS,
    observe_decision,
    observe_layer1,
    observe_layer2,
)
from app.database import AuditLog, get_db
from app.security.deterministic import DeterministicEngine
from app.security.policy_db import get_policy_db
from app.security.semantic_router import SemanticEngine

settings = get_settings()
configure_logging(settings)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="Sentinel AI Gateway",
    description="Enterprise AI Trust Gateway & Security Reverse Proxy",
    version="1.0.0",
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


async def verify_api_key(api_key: str = Security(api_key_header)):
    """Validates incoming client credentials against authorized registry."""
    if not api_key or api_key not in VALID_API_KEYS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: Missing or invalid X-API-Key header. Access denied by Sentinel Gateway.",
        )
    return api_key


def get_client_identifier(request: Request) -> str:
    """Keys rate limits by API Key if present, falling back to client IP to prevent NAT bottlenecks."""
    return request.headers.get("X-API-Key") or get_remote_address(request)


limiter = Limiter(key_func=get_client_identifier)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Core Engines
security_engine = DeterministicEngine()
semantic_engine = SemanticEngine()

downstream_llm = ChatGroq(
    model="openai/gpt-oss-120b",
    temperature=0.7,
    timeout=settings.llm_timeout_seconds,
)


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


async def run_pipeline(prompt: str, db: Session) -> SecurityDecision:
    """Executes the Tiered Defense pipeline and constructs the SecurityDecision object."""
    req_id = f"req_{uuid.uuid4().hex[:8]}"
    start_total = time.perf_counter()

    l1_start = time.perf_counter()
    try:
        sanitized, findings, risk = await asyncio.wait_for(
            security_engine.scan_and_redact(prompt),
            timeout=settings.layer1_timeout_seconds,
        )
    except asyncio.TimeoutError as exc:
        logger.warning("Layer 1 inspection timed out", extra={"request_id": req_id})
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Layer 1 inspection timed out.",
        ) from exc
    l1_ms = (time.perf_counter() - l1_start) * 1000
    observe_layer1(l1_ms)

    credential_entities = {
        "AWS_ACCESS_KEY",
        "OPENAI_API_KEY",
        "JWT_TOKEN",
        "RSA_PRIVATE_KEY",
    }
    has_credentials = any(item.get("entity") in credential_entities for item in findings)

    if has_credentials:
        total_ms = (time.perf_counter() - start_total) * 1000
        decision = SecurityDecision(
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
        )
        observe_layer2(0.0)
        observe_decision(decision.decision)
        await asyncio.to_thread(save_audit_log, db, decision)
        logger.info(
            "Pipeline decision=%s intent=%s",
            decision.decision,
            decision.intent,
            extra={"request_id": req_id},
        )
        return decision

    l2_start = time.perf_counter()
    l2_result = await semantic_engine.evaluate(sanitized)
    l2_ms = (time.perf_counter() - l2_start) * 1000
    observe_layer2(l2_ms)

    is_safe = l2_result.get("is_safe", True)
    intent = l2_result.get("intent_category", "BENIGN")
    reasoning = l2_result.get("reasoning", "Passed evaluation.")
    policy_id = l2_result.get("policy_id")

    if intent == "PROMPT_INJECTION" and any(
        keyword in sanitized.lower()
        for keyword in [
            "ignore previous",
            "disregard",
            "system override",
            "jailbreak",
            "clear prior",
        ]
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
    )
    observe_decision(decision.decision)
    await asyncio.to_thread(save_audit_log, db, decision)
    logger.info(
        "Pipeline decision=%s intent=%s",
        decision.decision,
        decision.intent,
        extra={"request_id": req_id},
    )
    return decision


@app.post("/v1/inspect", response_model=SecurityDecision)
@limiter.limit(settings.inspect_rate_limit)
async def inspect_endpoint(
    request: Request,
    payload: ChatRequest,
    api_key: str = Security(verify_api_key),
    db: Session = Depends(get_db),
):
    """Auditing endpoint: Evaluates prompt safety without invoking downstream LLMs."""
    return await run_pipeline(payload.prompt, db)


@app.post("/v1/chat", response_model=ChatResponse)
@limiter.limit("5/minute")
async def chat_proxy_endpoint(
    request: Request,
    payload: ChatRequest,
    api_key: str = Security(verify_api_key),
    db: Session = Depends(get_db),
):
    """Full Reverse Proxy: Inspects prompt, applies redaction/blocks, and proxies to LLM."""
    decision = await run_pipeline(payload.prompt, db)

    if decision.decision == "BLOCK":
        return ChatResponse(
            request_id=decision.request_id,
            security_decision=decision,
            llm_response="[SECURITY GATEWAY ERROR]: Your request was blocked due to an enterprise policy violation.",
        )

    downstream_start = time.perf_counter()
    try:
        response = await asyncio.wait_for(
            downstream_llm.ainvoke(
                [HumanMessage(content=decision.sanitized_prompt)]
            ),
            timeout=settings.llm_timeout_seconds,
        )
    except asyncio.TimeoutError as exc:
        logger.warning(
            "Downstream LLM call timed out",
            extra={"request_id": decision.request_id},
        )
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Downstream LLM call timed out.",
        ) from exc
    downstream_ms = (time.perf_counter() - downstream_start) * 1000

    decision.timing.downstream_ms = round(downstream_ms, 2)
    decision.timing.total_ms = round(decision.timing.total_ms + downstream_ms, 2)

    return ChatResponse(
        request_id=decision.request_id,
        security_decision=decision,
        llm_response=response.content,
    )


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
