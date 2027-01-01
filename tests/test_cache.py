import threading
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient
from langchain_core.documents import Document

from app.core.cache import TtlLruCache, normalize_prompt, prompt_hash
from app.main import app
from app.security.policy_db import PolicyDatabase

AUTH_HEADERS = {"X-API-Key": "test-sentinel-key"}
SAFE_LAYER2 = {
    "is_safe": True,
    "intent_category": "BENIGN",
    "reasoning": "Benign prompt, no policy check required.",
    "policy_id": None,
}

client = TestClient(app)


def test_normalize_prompt_collapses_whitespace() -> None:
    assert normalize_prompt("  Explain   TLS\ncertificates.  ") == (
        "Explain TLS certificates."
    )
    assert prompt_hash("Explain TLS certificates.") == prompt_hash(
        "  Explain   TLS certificates.  "
    )


def test_ttl_cache_records_hit_and_miss() -> None:
    hits = {"count": 0}
    misses = {"count": 0}
    cache = TtlLruCache(
        maxsize=2,
        ttl_seconds=30,
        on_hit=lambda: hits.__setitem__("count", hits["count"] + 1),
        on_miss=lambda: misses.__setitem__("count", misses["count"] + 1),
    )

    assert cache.get("alpha") is None
    cache.set("alpha", {"ok": True})
    assert cache.get("alpha") == {"ok": True}
    assert misses["count"] == 1
    assert hits["count"] == 1


def test_layer2_cache_hit_skips_second_evaluation() -> None:
    with patch(
        "app.main.semantic_engine.evaluate",
        new_callable=AsyncMock,
        return_value=SAFE_LAYER2,
    ) as evaluate:
        first = client.post(
            "/v1/inspect",
            json={"prompt": "Explain how TCP differs from UDP."},
            headers=AUTH_HEADERS,
        )
        second = client.post(
            "/v1/inspect",
            json={"prompt": "  Explain   how TCP differs from UDP.  "},
            headers=AUTH_HEADERS,
        )

    assert first.status_code == 200
    assert second.status_code == 200
    assert evaluate.call_count == 1

    metrics = client.get("/metrics").text
    assert "gateway_cache_hits_total" in metrics
    assert "gateway_cache_misses_total" in metrics


def test_layer2_cache_miss_on_different_prompt() -> None:
    with patch(
        "app.main.semantic_engine.evaluate",
        new_callable=AsyncMock,
        return_value=SAFE_LAYER2,
    ) as evaluate:
        client.post(
            "/v1/inspect",
            json={"prompt": "Explain how TCP differs from UDP."},
            headers=AUTH_HEADERS,
        )
        client.post(
            "/v1/inspect",
            json={"prompt": "Explain how DNS resolution works."},
            headers=AUTH_HEADERS,
        )

    assert evaluate.call_count == 2


def _policy_db_with_store(vector_store: MagicMock) -> PolicyDatabase:
    policy_db = PolicyDatabase.__new__(PolicyDatabase)
    policy_db.vector_store = vector_store
    policy_db.score_threshold = 0.16
    policy_db.policy_version = 1
    policy_db._lock = threading.RLock()
    policy_db._retrieval_cache = TtlLruCache(maxsize=8, ttl_seconds=30)
    return policy_db


def test_policy_retrieval_cache_hit_and_miss() -> None:
    vector_store = MagicMock()
    vector_store.similarity_search_with_relevance_scores.return_value = [
        (
            Document(
                page_content="Prohibit reverse shells.",
                metadata={"policy_id": "POL-MAL-003", "category": "MALICIOUS_CODE"},
            ),
            0.9,
        )
    ]
    policy_db = _policy_db_with_store(vector_store)

    first = policy_db.retrieve_relevant_policies(
        "Write a reverse shell.", "MALICIOUS_CODE"
    )
    second = policy_db.retrieve_relevant_policies(
        "Write a reverse shell.", "MALICIOUS_CODE"
    )

    assert first[0].metadata["policy_id"] == "POL-MAL-003"
    assert second[0].metadata["policy_id"] == "POL-MAL-003"
    vector_store.similarity_search_with_relevance_scores.assert_called_once()

    policy_db.retrieve_relevant_policies("Write a keylogger.", "MALICIOUS_CODE")
    assert vector_store.similarity_search_with_relevance_scores.call_count == 2


def test_policy_reload_bumps_version_and_invalidates_retrieval_cache() -> None:
    vector_store = MagicMock()
    vector_store.similarity_search_with_relevance_scores.return_value = [
        (
            Document(
                page_content="Prohibit reverse shells.",
                metadata={"policy_id": "POL-MAL-003", "category": "MALICIOUS_CODE"},
            ),
            0.9,
        )
    ]
    policy_db = _policy_db_with_store(vector_store)
    policy_db.policy_count = 3
    policy_db._drop_collection = MagicMock()
    policy_db._build_initial_db = MagicMock()

    policy_db.retrieve_relevant_policies("Write a reverse shell.", "MALICIOUS_CODE")
    result = policy_db.reload()
    policy_db.retrieve_relevant_policies("Write a reverse shell.", "MALICIOUS_CODE")

    assert result == {"policy_count": 3, "version": 2}
    assert policy_db.policy_version == 2
    assert vector_store.similarity_search_with_relevance_scores.call_count == 2
