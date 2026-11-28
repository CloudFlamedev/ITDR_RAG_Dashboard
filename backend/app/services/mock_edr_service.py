"""
Mock EDR (Endpoint Detection & Response) Service.

Simulates endpoint activity, process creation, authentication, network connections,
and memory modification telemetry for agentic threat investigation.

SAFETY CONTRACT:
1. ALL RECORDS IN THIS SERVICE ARE ENTIRELY SYNTHETIC AND SIMULATED.
2. Under no circumstances are command lines, scripts, or executables run.
3. No real endpoints, agents, or external EDR platforms are contacted.
4. All responses explicitly declare `is_simulated: True`.
"""

import logging
from typing import Dict, Any, List, Optional
from datetime import datetime
from pydantic import BaseModel, Field
from app.data.mock_security_scenarios import (
    get_all_edr_events,
    get_all_assets,
    get_asset_by_host,
    get_scenario,
)

logger = logging.getLogger(__name__)


class EDREventSchema(BaseModel):
    """Structured Pydantic schema representing a simulated EDR endpoint event."""
    event_id: str = Field(..., description="Unique simulated EDR event identifier (e.g., EDR-1001)")
    event_type: str = Field(
        ...,
        description="Type of endpoint event: process_execution, process_access, file_write, authentication, network_connection, token_manipulation, memory_modification, service_creation",
    )
    host: str = Field(..., description="Target endpoint hostname or cloud resource")
    user: str = Field(..., description="Associated user or service account name")
    process_name: Optional[str] = Field(default=None, description="Primary process name involved")
    parent_process: Optional[str] = Field(default=None, description="Parent process initiating activity")
    command_line: Optional[str] = Field(default=None, description="Simulated passive command line string (NEVER EXECUTED)")
    timestamp: str = Field(..., description="ISO 8601 UTC timestamp of observed activity")
    severity: str = Field(default="MEDIUM", description="Assessed event severity: CRITICAL, HIGH, MEDIUM, LOW")
    source: str = Field(default="MOCK_EDR", description="Provenance marker strictly set to MOCK_EDR")
    is_simulated: bool = Field(default=True, description="Safety invariant: always True for synthetic telemetry")
    technique_id: Optional[str] = Field(default=None, description="Associated MITRE ATT&CK technique ID if mapped")
    details: Dict[str, Any] = Field(default_factory=dict, description="Additional structured telemetry metadata")


class HostDetailsSchema(BaseModel):
    """Structured Pydantic schema representing simulated host asset details."""
    host: str = Field(..., description="Hostname or resource identifier")
    os: str = Field(default="Windows Server 2022", description="Operating system details")
    ip_address: str = Field(default="10.0.1.10", description="Primary IPv4 address")
    domain: str = Field(default="CORP.LOCAL", description="Enterprise domain or tenant")
    role: str = Field(default="Standard Host", description="Designated host role")
    is_domain_controller: bool = Field(default=False, description="Whether host is a domain controller")
    isolation_status: str = Field(default="NOT_ISOLATED", description="Simulated host isolation state")
    is_simulated: bool = Field(default=True, description="Safety invariant: always True")

    def __init__(self, **data: Any):
        super().__init__(**data)
        role_lower = (self.role or "").lower()
        host_lower = (self.host or "").lower()
        if "domain controller" in role_lower or "dc" in host_lower:
            self.is_domain_controller = True


class EDRSearchResponse(BaseModel):
    """Structured response container for EDR search queries."""
    total: int = Field(default=0, description="Total count of events matching search filters")
    total_events: int = Field(default=0, description="Total count of events matching search filters")
    events: List[EDREventSchema] = Field(default_factory=list, description="List of matching simulated EDR events")
    query_filters: Dict[str, Any] = Field(default_factory=dict, description="Active filters applied during search")
    source: str = Field(default="MOCK_EDR", description="Provenance marker strictly set to MOCK_EDR")
    is_simulated: bool = Field(default=True, description="Explicit synthetic telemetry marker")

    def __init__(self, **data: Any):
        if "total" not in data and "total_events" in data:
            data["total"] = data["total_events"]
        elif "total_events" not in data and "total" in data:
            data["total_events"] = data["total"]
        super().__init__(**data)


class MockEDRService:
    """
    Dedicated Mock EDR Service providing structured search and filtering
    across synthetic endpoint telemetry records.
    """

    def __init__(self, custom_events: Optional[List[Dict[str, Any]]] = None):
        """Initializes service with authoritative synthetic scenario records or custom test fixtures."""
        self._events_data: List[Dict[str, Any]] = (
            [dict(e) for e in custom_events] if custom_events is not None else get_all_edr_events()
        )

    def search_events(
        self,
        query: Optional[str] = None,
        host: Optional[str] = None,
        user: Optional[str] = None,
        event_type: Optional[str] = None,
        technique_id: Optional[str] = None,
        severity: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        limit: int = 50,
    ) -> EDRSearchResponse:
        """
        Searches and filters simulated EDR endpoint events based on structured criteria.
        Guarantees that input is parsed and filtered as data, never executed.
        """
        filtered = list(self._events_data)

        # 1. Host filter (case-insensitive substring/equality)
        if host:
            h_norm = host.strip().lower()
            filtered = [e for e in filtered if h_norm in e.get("host", "").lower()]

        # 2. User filter (case-insensitive substring/equality)
        if user:
            u_norm = user.strip().lower()
            filtered = [e for e in filtered if u_norm in e.get("user", "").lower()]

        # 3. Event Type filter
        if event_type:
            et_norm = event_type.strip().lower()
            filtered = [e for e in filtered if et_norm in e.get("event_type", "").lower()]

        # 4. Technique ID filter
        if technique_id:
            tid_norm = technique_id.strip().upper()
            filtered = [e for e in filtered if e.get("technique_id", "").upper() == tid_norm]

        # 5. Severity filter
        if severity:
            sev_norm = severity.strip().upper()
            filtered = [e for e in filtered if e.get("severity", "").upper() == sev_norm]

        # 6. Time Range filter
        if start_time:
            try:
                dt_start = datetime.fromisoformat(start_time.replace("Z", "+00:00"))
                filtered = [
                    e for e in filtered
                    if datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00")) >= dt_start
                ]
            except Exception as ex:
                logger.debug(f"Invalid start_time format in EDR search: {ex}")

        if end_time:
            try:
                dt_end = datetime.fromisoformat(end_time.replace("Z", "+00:00"))
                filtered = [
                    e for e in filtered
                    if datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00")) <= dt_end
                ]
            except Exception as ex:
                logger.debug(f"Invalid end_time format in EDR search: {ex}")

        # 7. Semantic/Keyword Query filter across command lines, processes, details
        if query and query.strip():
            terms = [t.lower() for t in query.strip().split() if len(t) > 2]
            if terms:
                def event_matches(e: Dict[str, Any]) -> bool:
                    searchable_parts = [
                        e.get("command_line", ""),
                        e.get("process_name", ""),
                        e.get("parent_process", ""),
                        e.get("event_type", ""),
                        e.get("host", ""),
                        e.get("user", ""),
                        e.get("technique_id", ""),
                        str(e.get("details", "")),
                    ]
                    full_text = " ".join(searchable_parts).lower()
                    return any(term in full_text for term in terms)

                filtered = [e for e in filtered if event_matches(e)]

        # Enforce safety invariant on all records
        validated_events: List[EDREventSchema] = []
        for e in filtered[:limit]:
            e_copy = dict(e)
            e_copy["is_simulated"] = True
            e_copy["source"] = "MOCK_EDR"
            validated_events.append(EDREventSchema(**e_copy))

        applied_filters = {
            "query": query,
            "host": host,
            "user": user,
            "event_type": event_type,
            "technique_id": technique_id,
            "severity": severity,
            "start_time": start_time,
            "end_time": end_time,
            "limit": limit,
        }

        return EDRSearchResponse(
            total_events=len(validated_events),
            events=validated_events,
            query_filters={k: v for k, v in applied_filters.items() if v is not None},
            is_simulated=True,
        )

    def search_process_events(
        self,
        host: Optional[str] = None,
        process_name: Optional[str] = None,
        user: Optional[str] = None,
        limit: int = 25,
    ) -> EDRSearchResponse:
        """Specialized search for process execution and process memory access events."""
        res = self.search_events(
            host=host,
            user=user,
            event_type="process",
            limit=limit,
        )
        if process_name:
            p_norm = process_name.strip().lower()
            filtered_events = [
                e for e in res.events
                if (e.process_name and p_norm in e.process_name.lower())
                or (e.parent_process and p_norm in e.parent_process.lower())
            ]
            return EDRSearchResponse(
                total_events=len(filtered_events),
                events=filtered_events,
                query_filters={"process_name": process_name, "host": host, "user": user},
                is_simulated=True,
            )
        return res

    def search_auth_events(
        self,
        host: Optional[str] = None,
        user: Optional[str] = None,
        limit: int = 25,
    ) -> EDRSearchResponse:
        """Specialized search for authentication and session events."""
        return self.search_events(
            host=host,
            user=user,
            event_type="authentication",
            limit=limit,
        )

    def get_host_details(self, host: str) -> Optional[HostDetailsSchema]:
        """Retrieves simulated endpoint host asset information."""
        if not host:
            return None
        asset = get_asset_by_host(host)
        if asset:
            return HostDetailsSchema(**asset)
        return None

    def get_user_events(self, user: str, limit: int = 25) -> List[EDREventSchema]:
        """Retrieves all simulated endpoint events attributed to a specific user."""
        return self.search_events(user=user, limit=limit).events
