import hashlib
import re
import threading
from collections.abc import Callable, Hashable
from typing import Any

from cachetools import TTLCache

from app.core.config import get_settings
from app.core.metrics import observe_cache_hit, observe_cache_miss

_WHITESPACE = re.compile(r"\s+")


def normalize_prompt(prompt: str) -> str:
    """Collapse surrounding and internal whitespace before hashing."""
    return _WHITESPACE.sub(" ", prompt.strip())


def prompt_hash(prompt: str) -> str:
    """Return a stable SHA-256 hex digest of the normalized prompt."""
    return hashlib.sha256(normalize_prompt(prompt).encode("utf-8")).hexdigest()


class TtlLruCache:
    """Thread-safe TTL cache with LRU eviction."""

    def __init__(
        self,
        maxsize: int,
        ttl_seconds: float,
        on_hit: Callable[[], None] | None = None,
        on_miss: Callable[[], None] | None = None,
    ) -> None:
        self._cache: TTLCache[Hashable, Any] = TTLCache(maxsize=maxsize, ttl=ttl_seconds)
        self._lock = threading.Lock()
        self._on_hit = on_hit
        self._on_miss = on_miss

    def get(self, key: Hashable) -> Any | None:
        with self._lock:
            try:
                value = self._cache[key]
            except KeyError:
                if self._on_miss is not None:
                    self._on_miss()
                return None
            if self._on_hit is not None:
                self._on_hit()
            return value

    def set(self, key: Hashable, value: Any) -> None:
        with self._lock:
            self._cache[key] = value

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()


_layer2_cache: TtlLruCache | None = None
_layer2_lock = threading.Lock()


def get_layer2_cache() -> TtlLruCache:
    """Return the process-wide Layer 2 evaluation cache."""
    global _layer2_cache
    with _layer2_lock:
        if _layer2_cache is None:
            settings = get_settings()
            _layer2_cache = TtlLruCache(
                maxsize=settings.layer2_cache_maxsize,
                ttl_seconds=settings.layer2_cache_ttl_seconds,
                on_hit=lambda: observe_cache_hit("layer2"),
                on_miss=lambda: observe_cache_miss("layer2"),
            )
        return _layer2_cache


def clear_layer2_cache() -> None:
    """Drop cached Layer 2 evaluation results."""
    get_layer2_cache().clear()


def build_policy_cache() -> TtlLruCache:
    """Construct a policy-retrieval cache from current settings."""
    settings = get_settings()
    return TtlLruCache(
        maxsize=settings.policy_cache_maxsize,
        ttl_seconds=settings.policy_cache_ttl_seconds,
        on_hit=lambda: observe_cache_hit("policy"),
        on_miss=lambda: observe_cache_miss("policy"),
    )
