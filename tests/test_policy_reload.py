from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient

from app.main import app, settings

AUTH_HEADERS = {"X-API-Key": "test-sentinel-key"}
ADMIN_HEADERS = {"X-Admin-Key": "test-admin-key"}
SAFE_LAYER2 = {
    "is_safe": True,
    "intent_category": "BENIGN",
    "reasoning": "Benign prompt, no policy check required.",
    "policy_id": None,
}

client = TestClient(app)


def test_reload_without_admin_key_returns_401() -> None:
    response = client.post("/admin/policies/reload")
    assert response.status_code == 401


def test_reload_with_wrong_admin_key_returns_403() -> None:
    response = client.post(
        "/admin/policies/reload",
        headers={"X-Admin-Key": "wrong-admin-key"},
    )
    assert response.status_code == 403


def test_reload_with_unset_admin_key_returns_403() -> None:
    with patch.object(settings, "sentinel_admin_key", None):
        response = client.post("/admin/policies/reload", headers=ADMIN_HEADERS)
    assert response.status_code == 403


def test_reload_with_valid_admin_key_returns_count_and_version() -> None:
    policy_db = MagicMock()
    policy_db.reload.return_value = {"policy_count": 3, "version": 2}

    with patch("app.main.get_policy_db", return_value=policy_db):
        response = client.post("/admin/policies/reload", headers=ADMIN_HEADERS)

    assert response.status_code == 200
    assert response.json() == {
        "status": "reloaded",
        "policy_count": 3,
        "version": 2,
    }
    policy_db.reload.assert_called_once()


def test_reload_invalidates_layer2_cache() -> None:
    policy_db = MagicMock()
    policy_db.reload.return_value = {"policy_count": 3, "version": 2}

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
        cached = client.post(
            "/v1/inspect",
            json={"prompt": "Explain how TCP differs from UDP."},
            headers=AUTH_HEADERS,
        )
        with patch("app.main.get_policy_db", return_value=policy_db):
            reload_response = client.post(
                "/admin/policies/reload",
                headers=ADMIN_HEADERS,
            )
        after_reload = client.post(
            "/v1/inspect",
            json={"prompt": "Explain how TCP differs from UDP."},
            headers=AUTH_HEADERS,
        )

    assert first.status_code == 200
    assert cached.status_code == 200
    assert reload_response.status_code == 200
    assert after_reload.status_code == 200
    assert evaluate.call_count == 2
