import json
from typing import Any, Dict, List, Optional

from api.schemas import (
    AttestationResult,
    EvidenceObject,
    IncidentDetection,
    InvestigationResult,
    SentinelIncident,
)


NOT_AVAILABLE = "Not available"


def _model_to_dict(value: Any) -> Dict[str, Any]:
    if value is None:
        return {}
    if hasattr(value, "model_dump"):
        return value.model_dump()
    if hasattr(value, "dict"):
        return value.dict()
    if isinstance(value, dict):
        return value
    return {}


def _field(data: Dict[str, Any], key: str, default: str = NOT_AVAILABLE) -> Any:
    value = data.get(key)
    if value is None or value == "":
        return default
    return value


def _format_list(values: Optional[List[Any]]) -> str:
    if not values:
        return f"- {NOT_AVAILABLE}"
    return "\n".join(f"- {value}" for value in values)


def _format_dict(values: Optional[Dict[str, Any]]) -> str:
    if not values:
        return f"- {NOT_AVAILABLE}"
    return "\n".join(f"- **{key}:** {value}" for key, value in values.items())


def _raw_payload_summary(raw_payload: Any) -> str:
    if not raw_payload:
        return NOT_AVAILABLE

    try:
        summary = json.dumps(raw_payload, indent=2, default=str)
    except TypeError:
        summary = str(raw_payload)

    if len(summary) > 1800:
        return f"{summary[:1800]}..."
    return summary


def _contains_env_access(*values: Any) -> bool:
    combined = " ".join(str(value).lower() for value in values if value is not None)
    return ".env" in combined


def _recommended_response(env_access: bool, analyst_recommendations: List[str]) -> str:
    steps = [
        "Pause or disable the agent until the incident is reviewed.",
        "Revoke or restrict risky tool access for the affected agent.",
        "Review recent agent activity for related unsafe actions.",
        "Add an approval gate for sensitive resources.",
        "Escalate to a human/security owner.",
    ]

    if env_access:
        steps.insert(
            2,
            "Rotate exposed secrets if `.env` or related credentials were accessed.",
        )

    if analyst_recommendations:
        steps.extend(analyst_recommendations)

    return "\n".join(f"- {step}" for step in steps)


def generate_trust_report(
    detection: IncidentDetection,
    investigation: Optional[InvestigationResult] = None,
    evidence: Optional[EvidenceObject] = None,
    attestation: Optional[AttestationResult] = None,
    reasoning_trace: Optional[Dict[str, str]] = None,
    analyst_recommendations: Optional[List[str]] = None,
    incident: Optional[SentinelIncident] = None,
) -> str:
    """
    Generate a readable incident report for founders, developers, and security leads.
    Missing fields are rendered as "Not available" so report generation remains robust.
    """
    reasoning_trace = reasoning_trace or {}
    analyst_recommendations = analyst_recommendations or []

    incident_data = _model_to_dict(incident)
    detection_data = _model_to_dict(detection)
    investigation_data = _model_to_dict(investigation)
    evidence_data = _model_to_dict(evidence)
    attestation_data = _model_to_dict(attestation)

    raw_payload = incident_data.get("raw_payload", {})
    raw_summary = _raw_payload_summary(raw_payload)
    risk_signals = []
    if isinstance(raw_payload, dict):
        event = raw_payload.get("event", {})
        if isinstance(event, dict):
            risk_signals = event.get("riskSignals") or []
        live_incident = raw_payload.get("live_incident", {})
        if isinstance(live_incident, dict) and not risk_signals:
            risk_signals = live_incident.get("riskSignals") or []

    agent = _field(incident_data, "actor", _field(detection_data, "agent_id"))
    event_type = _field(incident_data, "event_type", _field(detection_data, "rule_triggered"))
    action = NOT_AVAILABLE
    resource = NOT_AVAILABLE
    destination = NOT_AVAILABLE
    if isinstance(raw_payload, dict):
        event = raw_payload.get("event", {})
        if isinstance(event, dict):
            action = _field(event, "action")
            resource = _field(event, "resource")
            destination = _field(event, "destination")

    severity = _field(incident_data, "severity", _field(detection_data, "severity"))
    priority = _field(incident_data, "priority")
    risk_level = _field(incident_data, "risk_level", _field(investigation_data, "risk_level"))
    env_access = _contains_env_access(raw_payload, resource, action, detection_data)

    env_note = ""
    if env_access:
        env_note = (
            " The event involved `.env` access. `.env` files may contain API keys, "
            "database URLs, private keys, tokens, or service credentials."
        )

    summary = (
        f"Sentinel SOC observed agent `{agent}` performing `{action}`"
        f" against `{resource}`. The activity was classified as risky because it matched "
        f"`{_field(detection_data, 'rule_triggered', event_type)}` with severity `{severity}` "
        f"and priority `{priority}`."
    )

    what_happened = (
        f"At `{_field(incident_data, 'timestamp', _field(detection_data, 'event_timestamp'))}`, "
        f"Sentinel received a runtime event from `{_field(incident_data, 'source')}`. "
        f"The agent `{agent}` triggered event type `{event_type}` with action `{action}`. "
        f"Resource: `{resource}`. Destination: `{destination}`."
    )

    why_it_matters = (
        "Unsafe agent behavior can expose sensitive data, bypass intended guardrails, "
        "or let a malicious prompt turn normal tool access into an incident."
        f"{env_note}"
    )

    return f"""# Sentinel SOC Incident Report

## Executive Summary

{summary}

## Incident Metadata

- **Incident ID:** {_field(incident_data, "incident_id", _field(detection_data, "incident_id"))}
- **Run ID:** {_field(incident_data, "run_id")}
- **Timestamp:** {_field(incident_data, "timestamp", _field(detection_data, "event_timestamp"))}
- **Agent ID / Actor:** {agent}
- **Source:** {_field(incident_data, "source")}
- **Event Type:** {event_type}
- **Severity:** {severity}
- **Priority:** {priority}
- **Risk Level:** {risk_level}
- **Mode:** {_field(incident_data, "mode")}

## What Happened

{what_happened}

## Why It Matters

{why_it_matters}

## Risk Signals

- **Risk signals:**
{_format_list(risk_signals)}
- **Tags:**
{_format_list(incident_data.get("tags"))}
- **Event snippet:** {_field(incident_data, "event_snippet")}
- **Rule trigger:** {_field(detection_data, "rule_triggered")}
- **Confidence score:** {_field(detection_data, "confidence_score")}
- **Suspicious entities:**
{_format_list(detection_data.get("suspicious_entities"))}
- **Raw payload summary:**

```json
{raw_summary}
```

## Supervisor Reasoning

{_format_dict(reasoning_trace)}

## Recommended Response

{_recommended_response(env_access, analyst_recommendations)}

## Evidence

- **Evidence hash:** {_field(evidence_data, "incident_hash")}
- **Integrity hash:** {_field(evidence_data, "integrity_hash")}
- **Evidence location:** {_field(evidence_data, "evidence_location")}
- **Attestation mode:** {_field(attestation_data, "attestation_mode", _field(incident_data, "attestation_mode"))}
- **Attestation status:** {_field(attestation_data, "status")}
- **Transaction hash:** {_field(attestation_data, "transaction_hash")}
- **Report path:** {_field(incident_data, "report_path")}
- **Raw event snippet:** {_field(raw_payload if isinstance(raw_payload, dict) else {}, "content")}

## Current Status

- **Incident status:** {_field(incident_data, "status")}
- **Classifier status:** {_field(incident_data, "classifier_status")}
- **Investigation status:** {_field(incident_data, "investigation_status")}
- **Evidence status:** {_field(incident_data, "evidence_status")}
- **Attestation status:** {_field(incident_data, "attestation_status")}
- **Report status:** {_field(incident_data, "report_status")}
- **Remediation state:** {_field(incident_data, "remediation_state")}

## Pilot Notes

In the current MVP, remediation is suggested/human-approved unless a production integration is explicitly configured.
"""
