import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Dummy credentials so unit tests never need live secrets or Groq access.
os.environ.setdefault("GROQ_API_KEY", "test-groq-key")
os.environ.setdefault("SENTINEL_API_KEYS", "test-sentinel-key")
os.environ.setdefault("SENTINEL_GATEWAY_KEY", "test-sentinel-key")
os.environ.setdefault("SENTINEL_ADMIN_KEY", "test-admin-key")
os.environ.setdefault("SENTINEL_DEFAULT_MODE", "full")
os.environ.setdefault("POLICY_SCORE_THRESHOLD", "0.16")
os.environ.setdefault("SQLITE_DIR", str(ROOT / "data"))
os.environ.setdefault("CHROMA_PERSIST_DIRECTORY", str(ROOT / "chroma_data"))
os.environ.setdefault("UPSTREAM_BASE_URL", "https://upstream.test/v1")
os.environ.setdefault("UPSTREAM_API_KEY", "test-upstream-key")
os.environ.setdefault("UPSTREAM_DEFAULT_MODEL", "test-default-model")
os.environ.setdefault("CHAT_RATE_LIMIT", "1000/minute")
os.environ.setdefault("INSPECT_RATE_LIMIT", "1000/minute")


@pytest.fixture(autouse=True)
def _reset_layer2_cache() -> Iterator[None]:
    from app.core.cache import clear_layer2_cache

    clear_layer2_cache()
    yield
    clear_layer2_cache()
