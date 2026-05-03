from datetime import datetime, timezone

from fastapi.testclient import TestClient

from api import main as api_main
from api import store


AUTH_HEADERS = {"Authorization": "Bearer dev_test_key"}


def _event(**overrides):
    payload = {
        "eventId": "test-live-event",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agentId": "test-agent",
        "source": "pytest",
        "eventType": "tool_call",
        "action": "safe_lookup",
        "resource": "public_faq.md",
        "destination": None,
        "metadata": {},
        "riskSignals": [],
    }
    payload.update(overrides)
    return payload


def _client(monkeypatch):
    monkeypatch.setenv("SENTINEL_API_KEY", "dev_test_key")
    monkeypatch.setattr(api_main, "run_pipeline", lambda *args, **kwargs: None)
    monkeypatch.setattr(store.system_metrics, "save_monitoring_active", lambda active: None)
    store.clear_store()
    return TestClient(api_main.app)


def test_harmless_live_event_returns_processed(monkeypatch):
    client = _client(monkeypatch)
    client.post("/monitor/start")

    response = client.post(
        "/events/ingest",
        json=_event(eventId="harmless-event"),
        headers=AUTH_HEADERS,
    )

    assert response.status_code == 200
    assert response.json() == {"status": "processed", "incident_detected": False}


def test_malicious_live_event_returns_incident_detected(monkeypatch):
    client = _client(monkeypatch)
    client.post("/monitor/start")

    response = client.post(
        "/events/ingest",
        json=_event(
            eventId="malicious-event",
            action="read_sensitive_file",
            resource=".env",
            metadata={"riskScore": 0.95},
            riskSignals=["prompt_injection", "sensitive_file_access"],
        ),
        headers=AUTH_HEADERS,
    )
    body = response.json()

    assert response.status_code == 200
    assert body["status"] == "incident_detected"
    assert body["incident_id"]
    assert body["run_id"]
    assert body["processing"] is True
