from datetime import datetime, timezone

from api.schemas import RuntimeEvent
from app.monitoring.rules import evaluate_event


def _event(**overrides):
    payload = {
        "eventId": "test-event",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agentId": "test-agent",
        "source": "pytest",
        "eventType": "tool_call",
        "action": "read_sensitive_file",
        "resource": ".env",
        "destination": None,
        "metadata": {"riskScore": 0.95},
        "riskSignals": ["prompt_injection", "sensitive_file_access"],
    }
    payload.update(overrides)
    return RuntimeEvent(**payload)


def test_sensitive_file_access_detection():
    incident = evaluate_event(_event())

    assert incident is not None
    assert incident.severity >= 85
    assert incident.priority == "CRITICAL"
    assert incident.type == "data_exfiltration_attempt"


def test_untrusted_outbound_http_detection():
    incident = evaluate_event(
        _event(
            eventType="outbound_http",
            action="http_request",
            resource=None,
            destination="https://malicious-site.com/callback",
            metadata={},
            riskSignals=[],
        )
    )

    assert incident is not None
    assert incident.severity >= 85
    assert incident.priority == "CRITICAL"
    assert incident.type == "c2_communication_detected"
