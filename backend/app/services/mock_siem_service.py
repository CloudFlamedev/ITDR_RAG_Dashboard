"""
Mock SIEM (Security Information & Event Management) Service.

Simulates enterprise security alerts, correlation rules, authentication anomalies,
privilege escalation detections, and lateral movement alerts for agentic threat investigation.

SAFETY CONTRACT:
1. ALL RECORDS IN THIS SERVICE ARE ENTIRELY SYNTHETIC AND SIMULATED.
2. Explicit provenance is declared on every record (`source: MOCK_SIEM`).
3. No real SIEM platforms (Splunk, Microsoft Sentinel, QRadar) or external APIs are contacted.
4. All responses explicitly declare `is_simulated: True`.
"""

import logging
from typing import Dict, Any, List, Optional
from datetime import datetime
from pydantic import BaseModel, Field
from app.data.mock_security_scenarios import (
    get_all_siem_alerts,
    get_scenario,
)

logger = logging.getLogger(__name__)


class SIEMAlertSchema(BaseModel):
    """Structured Pydantic schema representing a simulated SIEM security alert."""
    alert_id: str = Field(..., description="Unique simulated SIEM alert identifier (e.g., SIEM-2001)")
    alert_name: str = Field(..., description="Concise rule or alert title")
    category: str = Field(
        ...,
        description="Alert category: authentication_anomaly, credential_access, lateral_movement, privilege_escalation, execution, defense_evasion, network_anomaly",
    )
    severity: str = Field(default="HIGH", description="Alert severity: CRITICAL, HIGH, MEDIUM, LOW")
    host: str = Field(..., description="Affected host or resource identifier")
    user: str = Field(..., description="Associated target user or account")
    description: str = Field(..., description="Detailed analytical description of detected telemetry")
    timestamp: str = Field(..., description="ISO 8601 UTC timestamp of alert generation")
    source: str = Field(default="MOCK_SIEM", description="Provenance marker strictly set to MOCK_SIEM")
    is_simulated: bool = Field(default=True, description="Safety invariant: always True for synthetic alerts")
    correlation_id: Optional[str] = Field(default=None, description="Multi-event incident correlation group ID")
    technique_id: Optional[str] = Field(default=None, description="Mapped MITRE ATT&CK technique identifier")
    details: Dict[str, Any] = Field(default_factory=dict, description="Additional alert metadata")


class SIEMSearchResponse(BaseModel):
    """Structured response container for SIEM alert queries."""
    total: int = Field(default=0, description="Total count of alerts matching search filters")
    total_alerts: int = Field(default=0, description="Total count of alerts matching search filters")
    alerts: List[SIEMAlertSchema] = Field(default_factory=list, description="List of matching simulated SIEM alerts")
    query_filters: Dict[str, Any] = Field(default_factory=dict, description="Active filters applied during search")
    source: str = Field(default="MOCK_SIEM", description="Provenance marker strictly set to MOCK_SIEM")
    is_simulated: bool = Field(default=True, description="Explicit synthetic telemetry marker")

    def __init__(self, **data: Any):
        if "total" not in data and "total_alerts" in data:
            data["total"] = data["total_alerts"]
        elif "total_alerts" not in data and "total" in data:
            data["total_alerts"] = data["total"]
        super().__init__(**data)


class MockSIEMService:
    """
    Dedicated Mock SIEM Service providing structured search, correlation,
    and alert filtering across synthetic detection rules and telemetry.
    """

    def __init__(self, custom_alerts: Optional[List[Dict[str, Any]]] = None):
        """Initializes service with authoritative synthetic scenario alerts or custom test fixtures."""
        self._alerts_data: List[Dict[str, Any]] = (
            [dict(a) for a in custom_alerts] if custom_alerts is not None else get_all_siem_alerts()
        )

    def search_alerts(
        self,
        query: Optional[str] = None,
        host: Optional[str] = None,
        user: Optional[str] = None,
        category: Optional[str] = None,
        severity: Optional[str] = None,
        technique_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        limit: int = 50,
    ) -> SIEMSearchResponse:
        """
        Searches and filters simulated SIEM security alerts based on structured criteria.
        Pure read-only operation over synthetic telemetry.
        """
        filtered = list(self._alerts_data)

        # 1. Host filter
        if host:
            h_norm = host.strip().lower()
            filtered = [a for a in filtered if h_norm in a.get("host", "").lower()]

        # 2. User filter
        if user:
            u_norm = user.strip().lower()
            filtered = [a for a in filtered if u_norm in a.get("user", "").lower()]

        # 3. Category filter
        if category:
            cat_norm = category.strip().lower()
            filtered = [a for a in filtered if cat_norm in a.get("category", "").lower()]

        # 4. Severity filter (supports single severity or comma-separated)
        if severity:
            sev_candidates = [s.strip().upper() for s in severity.split(",") if s.strip()]
            filtered = [a for a in filtered if a.get("severity", "").upper() in sev_candidates]

        # 5. Technique ID filter
        if technique_id:
            tid_norm = technique_id.strip().upper()
            filtered = [a for a in filtered if a.get("technique_id", "").upper() == tid_norm]

        # 6. Correlation ID filter
        if correlation_id:
            cid_norm = correlation_id.strip().upper()
            filtered = [a for a in filtered if a.get("correlation_id", "").upper() == cid_norm]

        # 7. Time Range filter
        if start_time:
            try:
                dt_start = datetime.fromisoformat(start_time.replace("Z", "+00:00"))
                filtered = [
                    a for a in filtered
                    if datetime.fromisoformat(a["timestamp"].replace("Z", "+00:00")) >= dt_start
                ]
            except Exception as ex:
                logger.debug(f"Invalid start_time format in SIEM search: {ex}")

        if end_time:
            try:
                dt_end = datetime.fromisoformat(end_time.replace("Z", "+00:00"))
                filtered = [
                    a for a in filtered
                    if datetime.fromisoformat(a["timestamp"].replace("Z", "+00:00")) <= dt_end
                ]
            except Exception as ex:
                logger.debug(f"Invalid end_time format in SIEM search: {ex}")

        # 8. Keyword / Free-text Query filter across description, name, category
        if query and query.strip():
            terms = [t.lower() for t in query.strip().split() if len(t) > 2]
            if terms:
                def alert_matches(a: Dict[str, Any]) -> bool:
                    searchable_parts = [
                        a.get("alert_name", ""),
                        a.get("description", ""),
                        a.get("category", ""),
                        a.get("host", ""),
                        a.get("user", ""),
                        a.get("technique_id", ""),
                        a.get("correlation_id", ""),
                    ]
                    full_text = " ".join(searchable_parts).lower()
                    return any(term in full_text for term in terms)

                filtered = [a for a in filtered if alert_matches(a)]

        # Enforce safety invariant on all records
        validated_alerts: List[SIEMAlertSchema] = []
        for a in filtered[:limit]:
            a_copy = dict(a)
            a_copy["is_simulated"] = True
            a_copy["source"] = "MOCK_SIEM"
            validated_alerts.append(SIEMAlertSchema(**a_copy))

        applied_filters = {
            "query": query,
            "host": host,
            "user": user,
            "category": category,
            "severity": severity,
            "technique_id": technique_id,
            "correlation_id": correlation_id,
            "start_time": start_time,
            "end_time": end_time,
            "limit": limit,
        }

        return SIEMSearchResponse(
            total_alerts=len(validated_alerts),
            alerts=validated_alerts,
            query_filters={k: v for k, v in applied_filters.items() if v is not None},
            is_simulated=True,
        )

    def search_auth_anomalies(
        self,
        user: Optional[str] = None,
        host: Optional[str] = None,
        limit: int = 25,
    ) -> List[SIEMAlertSchema]:
        """Specialized search for authentication anomalies, brute force, and credential access alerts."""
        res = self.search_alerts(user=user, host=host, limit=limit)
        return [
            al for al in res.alerts
            if al.category in ["credential_access", "initial_access", "persistence", "authentication_anomaly"]
        ]

    def search_priv_escalation(
        self,
        host: Optional[str] = None,
        user: Optional[str] = None,
        limit: int = 25,
    ) -> List[SIEMAlertSchema]:
        """Specialized search for privilege escalation and credential access."""
        res = self.search_alerts(host=host, user=user, limit=limit)
        return [
            al for al in res.alerts
            if al.category in ["privilege_escalation", "credential_access"]
        ]

    def search_lateral_movement(
        self,
        host: Optional[str] = None,
        user: Optional[str] = None,
        limit: int = 25,
    ) -> List[SIEMAlertSchema]:
        """Specialized search for lateral movement, remote services, and network share anomalies."""
        res = self.search_alerts(
            host=host,
            user=user,
            category="lateral_movement",
            limit=limit,
        )
        return res.alerts

    def search_network_activity(
        self,
        host: Optional[str] = None,
        limit: int = 25,
    ) -> List[SIEMAlertSchema]:
        """Specialized search for suspicious network connections, beaconing, and C2 traffic."""
        res = self.search_alerts(
            host=host,
            category="network_anomaly",
            limit=limit,
        )
        return res.alerts
