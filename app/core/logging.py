import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

from app.core.config import Settings, get_settings

_REDACTED = "[REDACTED]"
_TOKEN_PATTERNS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+=/]+"),
    re.compile(r"(?i)(x-api-key\s*[:=]\s*)(\S+)"),
)


def redact_text(value: str, secrets: list[str] | None = None) -> str:
    """Mask configured secrets and common credential shapes in a log string."""
    redacted = value
    for secret in secrets or []:
        if secret:
            redacted = redacted.replace(secret, _REDACTED)
    for pattern in _TOKEN_PATTERNS:
        if pattern.groups:
            redacted = pattern.sub(lambda match: f"{match.group(1)}{_REDACTED}", redacted)
        else:
            redacted = pattern.sub(_REDACTED, redacted)
    return redacted


class RedactingFilter(logging.Filter):
    def __init__(self, secrets: list[str] | None = None) -> None:
        super().__init__()
        self.secrets = secrets or []

    def filter(self, record: logging.LogRecord) -> bool:
        # Format first so %-style args keep their original types, then redact.
        record.msg = redact_text(record.getMessage(), self.secrets)
        record.args = ()
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        request_id = getattr(record, "request_id", None)
        if request_id:
            payload["request_id"] = request_id
        mode = getattr(record, "mode", None)
        if mode:
            payload["mode"] = mode
        if record.exc_info:
            payload["exc_info"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=True)


def configure_logging(settings: Settings | None = None) -> None:
    """Install JSON logging with secret redaction on the root logger."""
    runtime = settings or get_settings()
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    handler.addFilter(RedactingFilter(runtime.secret_values()))

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(runtime.log_level.upper())
