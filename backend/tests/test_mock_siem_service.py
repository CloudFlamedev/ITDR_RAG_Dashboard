"""
Tests for MockSIEMService (Phase 2: Mock SIEM Integration).
Verifies synthetic alert search, category filtering, severity filtering, technique filtering, and invariants.
"""

import pytest
from app.services.mock_siem_service import MockSIEMService, SIEMAlertSchema


@pytest.fixture
def siem_service():
    return MockSIEMService()


def test_siem_service_search_all(siem_service):
    """Verifies that search_alerts returns simulated alerts with correct invariants."""
    res = siem_service.search_alerts(limit=50)
    assert res.total > 0
    assert len(res.alerts) > 0
    assert res.is_simulated is True
    assert res.source == "MOCK_SIEM"

    for al in res.alerts:
        assert isinstance(al, SIEMAlertSchema)
        assert al.is_simulated is True
        assert al.source == "MOCK_SIEM"
        assert al.alert_id.startswith("SIEM-")
        assert al.alert_name
        assert al.category
        assert al.severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]


def test_siem_service_filter_by_severity(siem_service):
    """Verifies filtering by severity level."""
    res = siem_service.search_alerts(severity="CRITICAL")
    assert res.total > 0
    for al in res.alerts:
        assert al.severity == "CRITICAL"


def test_siem_service_filter_by_category(siem_service):
    """Verifies filtering by alert category."""
    res = siem_service.search_alerts(category="credential_access")
    assert res.total > 0
    for al in res.alerts:
        assert al.category == "credential_access"


def test_siem_service_filter_by_host(siem_service):
    """Verifies filtering by hostname."""
    res = siem_service.search_alerts(host="DC-01")
    assert res.total > 0
    for al in res.alerts:
        assert "DC-01" in al.host


def test_siem_service_filter_by_user(siem_service):
    """Verifies filtering by username."""
    res = siem_service.search_alerts(user="svc_admin")
    assert res.total > 0
    for al in res.alerts:
        assert "svc_admin" in al.user.lower()


def test_siem_service_filter_by_technique(siem_service):
    """Verifies filtering by correlating ATT&CK technique ID."""
    res = siem_service.search_alerts(technique_id="T1003.001")
    assert res.total > 0
    for al in res.alerts:
        assert al.technique_id == "T1003.001"


def test_siem_service_query_text(siem_service):
    """Verifies free-text search across alert name and description."""
    res = siem_service.search_alerts(query="LSASS")
    assert res.total > 0
    for al in res.alerts:
        corpus = f"{al.alert_name} {al.description}".lower()
        assert "lsass" in corpus


def test_siem_service_specialized_helpers(siem_service):
    """Verifies specialized anomaly search helpers."""
    auth_anomalies = siem_service.search_auth_anomalies()
    assert isinstance(auth_anomalies, list)
    for al in auth_anomalies:
        assert al.category in ["credential_access", "initial_access", "persistence", "authentication_anomaly"]

    priv_escalations = siem_service.search_priv_escalation()
    assert isinstance(priv_escalations, list)
    for al in priv_escalations:
        assert al.category in ["privilege_escalation", "credential_access"]

    lateral = siem_service.search_lateral_movement()
    assert isinstance(lateral, list)
    for al in lateral:
        assert al.category == "lateral_movement"


def test_siem_service_empty_results(siem_service):
    """Verifies handling of non-matching queries without errors."""
    res = siem_service.search_alerts(query="completely_unmatched_telemetry_token_9999")
    assert res.total == 0
    assert len(res.alerts) == 0
    assert res.is_simulated is True
