from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_health_reports_liveness_and_config() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["service"] == "sentinel-gateway"
    assert payload["status"] == "healthy"
    assert payload["config_ready"] is True


def test_ready_returns_200_when_config_and_chroma_are_available() -> None:
    policy_db = MagicMock()
    policy_db.check_ready.return_value = None

    with patch("app.main.get_policy_db", return_value=policy_db):
        response = client.get("/ready")

    assert response.status_code == 200
    assert response.json()["status"] == "ready"
    policy_db.check_ready.assert_called_once()


def test_ready_returns_503_when_config_is_missing() -> None:
    mock_settings = MagicMock()
    mock_settings.missing_required_config.return_value = ["GROQ_API_KEY"]
    with patch("app.main.settings", mock_settings):
        response = client.get("/ready")

    assert response.status_code == 503
    payload = response.json()
    assert payload["status"] == "not_ready"
    assert payload["reason"] == "missing_config"
    assert payload["missing"] == ["GROQ_API_KEY"]


def test_ready_returns_503_when_chroma_is_unavailable() -> None:
    policy_db = MagicMock()
    policy_db.check_ready.side_effect = RuntimeError("chroma down")

    with patch("app.main.get_policy_db", return_value=policy_db):
        response = client.get("/ready")

    assert response.status_code == 503
    payload = response.json()
    assert payload["status"] == "not_ready"
    assert payload["reason"] == "chromadb_unavailable"
