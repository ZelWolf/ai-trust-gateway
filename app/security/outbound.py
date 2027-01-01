import logging
from dataclasses import dataclass, field
from typing import Any, Literal

from app.core.config import get_settings
from app.security.deterministic import DeterministicEngine, has_hard_block_findings

logger = logging.getLogger(__name__)

OutboundAction = Literal["ALLOW", "REDACT", "BLOCK"]


@dataclass
class OutboundScanResult:
    action: OutboundAction
    sanitized_text: str
    findings: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class StreamRelease:
    action: OutboundAction
    text: str
    findings: list[dict[str, Any]] = field(default_factory=list)


async def scan_outbound_text(
    engine: DeterministicEngine, text: str
) -> OutboundScanResult:
    """Scan assistant text with Layer 1 and map findings to ALLOW/REDACT/BLOCK."""
    if not text:
        return OutboundScanResult(action="ALLOW", sanitized_text=text, findings=[])

    sanitized, findings, _risk = await engine.scan_and_redact(text)
    if has_hard_block_findings(findings):
        return OutboundScanResult(
            action="BLOCK", sanitized_text=sanitized, findings=findings
        )
    if findings:
        return OutboundScanResult(
            action="REDACT", sanitized_text=sanitized, findings=findings
        )
    return OutboundScanResult(action="ALLOW", sanitized_text=text, findings=[])


class StreamHoldbackScanner:
    """Buffers streamed tokens so Layer 1 can catch secrets and PII split across chunks."""

    def __init__(
        self,
        engine: DeterministicEngine,
        window_chars: int | None = None,
    ) -> None:
        settings = get_settings()
        self.engine = engine
        self.window_chars = (
            window_chars
            if window_chars is not None
            else settings.stream_scan_window_chars
        )
        self._raw = ""

    @property
    def remaining_text(self) -> str:
        return self._raw

    def clear(self) -> None:
        self._raw = ""

    async def push(self, delta: str) -> StreamRelease:
        self._raw += delta
        return await self._release(final=False)

    async def flush(self) -> StreamRelease:
        return await self._release(final=True)

    async def _release(self, final: bool) -> StreamRelease:
        if not self._raw:
            return StreamRelease(action="ALLOW", text="")

        sanitized, findings, _risk = await self.engine.scan_and_redact(self._raw)
        if has_hard_block_findings(findings):
            logger.info("Outbound stream blocked after Layer 1 secret detection")
            return StreamRelease(action="BLOCK", text="", findings=findings)

        if final:
            self._raw = ""
            action: OutboundAction = "REDACT" if findings else "ALLOW"
            return StreamRelease(action=action, text=sanitized, findings=findings)

        if len(self._raw) <= self.window_chars:
            return StreamRelease(action="ALLOW", text="", findings=findings)

        release_end = len(self._raw) - self.window_chars
        for item in findings:
            start, end = item.get("range", [0, 0])
            if start < release_end < end:
                release_end = start

        if release_end <= 0:
            return StreamRelease(action="ALLOW", text="", findings=findings)

        prefix = self._raw[:release_end]
        prefix_sanitized, prefix_findings, _prefix_risk = (
            await self.engine.scan_and_redact(prefix)
        )
        if has_hard_block_findings(prefix_findings):
            logger.info("Outbound stream blocked after Layer 1 secret detection")
            return StreamRelease(action="BLOCK", text="", findings=prefix_findings)

        self._raw = self._raw[release_end:]
        action = "REDACT" if prefix_findings else "ALLOW"
        return StreamRelease(
            action=action, text=prefix_sanitized, findings=prefix_findings
        )
