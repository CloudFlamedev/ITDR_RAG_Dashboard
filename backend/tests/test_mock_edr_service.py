"""
Tests for MockEDRService (Phase 2: Mock EDR Integration).
Verifies synthetic search, host/user filtering, technique filtering, host details, and invariants.
"""

import pytest
from app.services.mock_edr_service import MockEDRService, EDREventSchema, HostDetailsSchema


@pytest.fixture
def edr_service():
    return MockEDRService()


def test_edr_service_search_all(edr_service):
    """Verifies that search_events returns simulated events with correct invariants."""
    res = edr_service.search_events(limit=50)
    assert res.total > 0
    assert len(res.events) > 0
    assert res.is_simulated is True
    assert res.source == "MOCK_EDR"

    for ev in res.events:
        assert isinstance(ev, EDREventSchema)
        assert ev.is_simulated is True
        assert ev.source == "MOCK_EDR"
        assert ev.event_id.startswith("EDR-")
        assert ev.host
        assert ev.user
        assert ev.event_type


def test_edr_service_filter_by_host(edr_service):
    """Verifies filtering by hostname."""
    res = edr_service.search_events(host="DC-01")
    assert res.total > 0
    for ev in res.events:
        assert "DC-01" in ev.host


def test_edr_service_filter_by_user(edr_service):
    """Verifies filtering by username."""
    res = edr_service.search_events(user="svc_admin")
    assert res.total > 0
    for ev in res.events:
        assert "svc_admin" in ev.user.lower()


def test_edr_service_filter_by_technique(edr_service):
    """Verifies filtering by ATT&CK technique ID."""
    res = edr_service.search_events(technique_id="T1003.001")
    assert res.total > 0
    for ev in res.events:
        assert ev.technique_id == "T1003.001"


def test_edr_service_filter_by_event_type(edr_service):
    """Verifies filtering by event type."""
    res = edr_service.search_events(event_type="process_execution")
    assert res.total > 0
    for ev in res.events:
        assert ev.event_type == "process_execution"


def test_edr_service_query_text(edr_service):
    """Verifies free-text search across command line and process name."""
    res = edr_service.search_events(query="powershell")
    assert res.total > 0
    for ev in res.events:
        text_corpus = f"{ev.command_line or ''} {ev.process_name or ''} {ev.parent_process or ''} {getattr(ev, 'details', {}) or ''}".lower()
        assert "powershell" in text_corpus


def test_edr_service_empty_results(edr_service):
    """Verifies handling of non-matching queries without raising errors."""
    res = edr_service.search_events(query="nonexistent_xyz_telemetry_query_12345")
    assert res.total == 0
    assert len(res.events) == 0
    assert res.is_simulated is True


def test_edr_service_get_host_details(edr_service):
    """Verifies host details retrieval for simulated hosts."""
    host = edr_service.get_host_details("DC-01")
    assert host is not None
    assert isinstance(host, HostDetailsSchema)
    assert "DC-01" in host.host
    assert host.is_domain_controller is True

    # Unknown host returns None
    assert edr_service.get_host_details("NONEXISTENT-HOST-99") is None


def test_edr_service_get_user_events(edr_service):
    """Verifies retrieval of user-specific events."""
    events = edr_service.get_user_events("svc_admin")
    assert isinstance(events, list)
    assert len(events) > 0
    for ev in events:
        assert "svc_admin" in ev.user.lower()
