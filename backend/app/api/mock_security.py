"""
Mock Security API Endpoints for Phase 2: Mock EDR & SIEM Integration.

Exposes REST endpoints to query synthetic EDR events, SIEM alerts, asset metadata,
and predefined security scenarios. All data served is strictly simulated and
flagged with `is_simulated: True`.
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.services.mock_edr_service import MockEDRService, EDRSearchResponse, HostDetailsSchema
from app.services.mock_siem_service import MockSIEMService, SIEMSearchResponse
from app.data.mock_security_scenarios import (
    MOCK_SECURITY_SCENARIOS,
    get_scenario_by_id,
    list_scenario_summaries,
    get_asset_by_id,
    SecurityScenario,
)

router = APIRouter(prefix="/api/mock-security", tags=["Mock Security Telemetry"])

edr_service = MockEDRService()
siem_service = MockSIEMService()


class ScenarioSummarySchema(BaseModel):
    scenario_id: str
    name: str
    description: str
    category: str
    attack_technique_ids: List[str]
    target_hosts: List[str]
    target_users: List[str]
    edr_events_count: int
    siem_alerts_count: int


class MockSecurityHealthResponse(BaseModel):
    status: str = "healthy"
    service: str = "Mock Security Telemetry (EDR & SIEM)"
    is_simulated: bool = True
    scenarios_available: int
    total_edr_events: int
    total_siem_alerts: int


@router.get(
    "/health",
    response_model=MockSecurityHealthResponse,
    summary="Mock security telemetry health and capability check",
)
def get_mock_security_health():
    """Returns the operational status of the mock EDR and SIEM services."""
    all_edr = edr_service.search_events(limit=100)
    all_siem = siem_service.search_alerts(limit=100)
    return MockSecurityHealthResponse(
        scenarios_available=len(MOCK_SECURITY_SCENARIOS),
        total_edr_events=all_edr.total,
        total_siem_alerts=all_siem.total,
    )


@router.get(
    "/scenarios",
    response_model=List[ScenarioSummarySchema],
    summary="List all predefined synthetic attack scenarios",
)
def list_scenarios():
    """Lists available synthetic scenarios covering ITDR threat modeling use cases."""
    return list_scenario_summaries()


@router.get(
    "/scenarios/{scenario_id}",
    response_model=SecurityScenario,
    summary="Get detailed scenario data including telemetry and assets",
)
def get_scenario(scenario_id: str):
    """Retrieves full telemetry, events, alerts, and assets for a given scenario ID."""
    scenario = get_scenario_by_id(scenario_id)
    if not scenario:
        raise HTTPException(status_code=404, detail=f"Scenario '{scenario_id}' not found.")
    return scenario


@router.get(
    "/edr/events/search",
    response_model=EDRSearchResponse,
    summary="Search simulated EDR events",
)
def search_edr_events(
    query: Optional[str] = Query(None, description="Free-text search across process command lines and descriptions"),
    host: Optional[str] = Query(None, description="Filter by hostname (e.g. DC-01, WS-042)"),
    user: Optional[str] = Query(None, description="Filter by user account (e.g. svc_backup, jdoe)"),
    event_type: Optional[str] = Query(None, description="Filter by event type (e.g. process_execution, memory_access)"),
    technique_id: Optional[str] = Query(None, description="Filter by correlating ATT&CK technique ID"),
    limit: int = Query(20, ge=1, le=100, description="Maximum number of events to return"),
):
    """Search mock EDR events matching query parameters."""
    return edr_service.search_events(
        query=query,
        host=host,
        user=user,
        event_type=event_type,
        technique_id=technique_id,
        limit=limit,
    )


@router.get(
    "/siem/alerts/search",
    response_model=SIEMSearchResponse,
    summary="Search simulated SIEM security alerts",
)
def search_siem_alerts(
    query: Optional[str] = Query(None, description="Free-text search across alert names and descriptions"),
    host: Optional[str] = Query(None, description="Filter by hostname"),
    user: Optional[str] = Query(None, description="Filter by user account"),
    category: Optional[str] = Query(None, description="Filter by alert category (e.g. credential_access, lateral_movement)"),
    severity: Optional[str] = Query(None, description="Filter by severity (e.g. CRITICAL, HIGH, MEDIUM)"),
    technique_id: Optional[str] = Query(None, description="Filter by correlating ATT&CK technique ID"),
    limit: int = Query(20, ge=1, le=100, description="Maximum number of alerts to return"),
):
    """Search mock SIEM alerts matching query parameters."""
    return siem_service.search_alerts(
        query=query,
        host=host,
        user=user,
        category=category,
        severity=severity,
        technique_id=technique_id,
        limit=limit,
    )


@router.get(
    "/assets/{asset_id}",
    response_model=HostDetailsSchema,
    summary="Get simulated host asset details",
)
def get_asset(asset_id: str):
    """Retrieves asset hardware, OS, and domain details for a specified hostname or asset ID."""
    asset = get_asset_by_id(asset_id)
    if not asset:
        # Also check edr_service host details
        host_details = edr_service.get_host_details(asset_id)
        if host_details:
            return host_details
        raise HTTPException(status_code=404, detail=f"Asset '{asset_id}' not found.")
    return HostDetailsSchema(**asset)
