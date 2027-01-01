from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_metrics_exposes_request_decision_and_latency_series() -> None:
    health = client.get("/health")
    assert health.status_code == 200

    response = client.get("/metrics")
    assert response.status_code == 200
    body = response.text
    assert "gateway_http_requests_total" in body
    assert "gateway_decisions_total" in body
    assert "gateway_layer1_latency_seconds" in body
    assert "gateway_layer2_latency_seconds" in body
    assert "gateway_cache_hits_total" in body
    assert "gateway_cache_misses_total" in body
    assert "gateway_pipeline_mode_total" in body
