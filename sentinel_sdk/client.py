from datetime import datetime, timezone
import uuid

import requests


class SentinelClient:
    def __init__(self, base_url: str, api_key: str | None = None):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key

    def _headers(self) -> dict:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def log_event(
        self,
        agent_id: str,
        event_type: str,
        action: str,
        resource: str | None = None,
        source: str = "sentinel-sdk",
        metadata: dict | None = None,
        risk_signals: list[str] | None = None,
        destination: str | None = None,
    ) -> dict:
        payload = {
            "eventId": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "agentId": agent_id,
            "source": source,
            "eventType": event_type,
            "action": action,
            "resource": resource,
            "destination": destination,
            "metadata": metadata or {},
            "riskSignals": risk_signals or [],
        }

        response = requests.post(
            f"{self.base_url}/events/ingest",
            json=payload,
            headers=self._headers(),
        )
        response.raise_for_status()
        return response.json()

    def log_prompt(self, agent_id: str, prompt: str) -> dict:
        return self.log_event(
            agent_id=agent_id,
            event_type="prompt",
            action="user_prompt",
            metadata={"prompt": prompt},
        )

    def log_tool_call(
        self,
        agent_id: str,
        tool: str,
        action: str,
        resource: str | None = None,
        metadata: dict | None = None,
        risk_signals: list[str] | None = None,
    ) -> dict:
        event_metadata = dict(metadata or {})
        event_metadata["tool"] = tool

        return self.log_event(
            agent_id=agent_id,
            event_type="tool_call",
            action=action,
            resource=resource,
            metadata=event_metadata,
            risk_signals=risk_signals,
        )
