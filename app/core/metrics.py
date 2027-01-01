from prometheus_client import Counter, Histogram

HTTP_REQUESTS = Counter(
    "gateway_http_requests_total",
    "Total HTTP requests handled by the gateway.",
    ["method", "path", "status"],
)
DECISIONS = Counter(
    "gateway_decisions_total",
    "Security decisions emitted by the gateway pipeline.",
    ["decision"],
)
LAYER1_LATENCY = Histogram(
    "gateway_layer1_latency_seconds",
    "Layer 1 deterministic inspection latency in seconds.",
)
LAYER2_LATENCY = Histogram(
    "gateway_layer2_latency_seconds",
    "Layer 2 semantic evaluation latency in seconds.",
)
CACHE_HITS = Counter(
    "gateway_cache_hits_total",
    "Cache hits for Layer 2 evaluation and policy retrieval.",
    ["cache"],
)
CACHE_MISSES = Counter(
    "gateway_cache_misses_total",
    "Cache misses for Layer 2 evaluation and policy retrieval.",
    ["cache"],
)
PIPELINE_MODE = Counter(
    "gateway_pipeline_mode_total",
    "Pipeline evaluations by selected inspection mode.",
    ["mode"],
)


def observe_decision(decision: str) -> None:
    DECISIONS.labels(decision=decision).inc()


def observe_layer1(latency_ms: float) -> None:
    LAYER1_LATENCY.observe(max(latency_ms, 0.0) / 1000.0)


def observe_layer2(latency_ms: float) -> None:
    LAYER2_LATENCY.observe(max(latency_ms, 0.0) / 1000.0)


def observe_cache_hit(cache_name: str) -> None:
    CACHE_HITS.labels(cache=cache_name).inc()


def observe_cache_miss(cache_name: str) -> None:
    CACHE_MISSES.labels(cache=cache_name).inc()


def observe_pipeline_mode(mode: str) -> None:
    PIPELINE_MODE.labels(mode=mode).inc()
