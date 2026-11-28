"""
Tests for EvidenceNormalizer (Phase 2: Evidence Normalization).
Verifies normalization across ATT&CK, D3FEND, EDR, and SIEM evidence types,
provenance preservation, timestamp preservation, and is_simulated flagging.
"""

from app.services.evidence_normalizer import EvidenceNormalizer, NormalizedEvidenceSchema


def test_normalize_attack_candidate():
    """Verifies that ATT&CK candidates are normalized as non-simulated reference knowledge."""
    cand = {
        "technique_id": "T1003.001",
        "name": "OS Credential Dumping: LSASS Memory",
        "description": "Adversaries may attempt to access credential material stored in LSASS memory.",
        "tactics": ["Credential Access"],
        "similarity_score": 0.88,
        "is_exact_match": True,
        "evidence_snippets": [{"source_id": "att-tech-T1003.001", "excerpt": "LSASS memory dump"}],
    }

    norm = EvidenceNormalizer.normalize_attack_candidate(cand)
    assert isinstance(norm, NormalizedEvidenceSchema)
    assert norm.source_system == "MITRE_ATTACK"
    assert norm.evidence_id == "att-tech-T1003.001"
    assert norm.technique_id == "T1003.001"
    assert norm.is_simulated is False
    assert norm.confidence_score == 0.88
    assert norm.provenance == "MITRE ATT&CK Knowledge Base"


def test_normalize_d3fend_countermeasure():
    """Verifies that D3FEND countermeasures are normalized as non-simulated defensive knowledge."""
    d3f = {
        "d3fend_id": "D3-LMA",
        "name": "LSASS Memory Access Analysis",
        "definition": "Analyze memory access handles requesting LSASS access.",
        "relationship_type": "detects",
        "provenance": "MITRE D3FEND Ontology",
    }

    norm = EvidenceNormalizer.normalize_d3fend_countermeasure(d3f)
    assert isinstance(norm, NormalizedEvidenceSchema)
    assert norm.source_system == "MITRE_D3FEND"
    assert norm.evidence_id == "d3f-tech-D3-LMA"
    assert norm.d3fend_id == "D3-LMA"
    assert norm.is_simulated is False
    assert norm.provenance == "MITRE D3FEND Ontology"


def test_normalize_edr_event():
    """Verifies that EDR events are normalized as simulated runtime evidence."""
    ev = {
        "event_id": "EDR-EVT-101",
        "event_type": "memory_access",
        "timestamp": "2026-11-20T14:32:00Z",
        "host": "DC-01",
        "user": "svc_backup",
        "process_name": "mimikatz.exe",
        "command_line": "mimikatz.exe sekurlsa::logonpasswords",
        "technique_id": "T1003.001",
        "severity": "CRITICAL",
        "is_simulated": True,
    }

    norm = EvidenceNormalizer.normalize_edr_event(ev)
    assert isinstance(norm, NormalizedEvidenceSchema)
    assert norm.source_system == "MOCK_EDR"
    assert norm.evidence_id == "edr-event-EDR-EVT-101"
    assert norm.raw_event_id == "EDR-EVT-101"
    assert norm.technique_id == "T1003.001"
    assert norm.host == "DC-01"
    assert norm.user == "svc_backup"
    assert norm.timestamp == "2026-11-20T14:32:00Z"
    assert norm.is_simulated is True
    assert norm.provenance == "Simulated EDR Endpoint Telemetry"


def test_normalize_siem_alert():
    """Verifies that SIEM alerts are normalized as simulated runtime evidence."""
    al = {
        "alert_id": "SIEM-ALT-201",
        "alert_name": "LSASS Process Memory Dump Detected",
        "category": "credential_access",
        "severity": "CRITICAL",
        "timestamp": "2026-11-20T14:33:00Z",
        "host": "DC-01",
        "user": "svc_backup",
        "technique_id": "T1003.001",
        "description": "Suspicious handle opened to LSASS process with PROCESS_ALL_ACCESS",
        "is_simulated": True,
    }

    norm = EvidenceNormalizer.normalize_siem_alert(al)
    assert isinstance(norm, NormalizedEvidenceSchema)
    assert norm.source_system == "MOCK_SIEM"
    assert norm.evidence_id == "siem-alert-SIEM-ALT-201"
    assert norm.raw_event_id == "SIEM-ALT-201"
    assert norm.technique_id == "T1003.001"
    assert norm.host == "DC-01"
    assert norm.user == "svc_backup"
    assert norm.timestamp == "2026-11-20T14:33:00Z"
    assert norm.is_simulated is True
    assert norm.provenance == "Simulated SIEM Security Alerts"


def test_normalize_collection_combined():
    """Verifies that normalize_collection combines all 4 types and preserves distinction."""
    cands = [{"technique_id": "T1003.001", "name": "LSASS Dumping", "similarity_score": 0.85}]
    d3fs = [{"d3fend_id": "D3-LMA", "name": "LSASS Memory Access Analysis"}]
    edrs = [{"event_id": "EDR-001", "host": "DC-01", "user": "admin", "event_type": "process_execution"}]
    siems = [{"alert_id": "SIEM-001", "alert_name": "Suspicious Exec", "category": "execution", "severity": "HIGH"}]

    collection = EvidenceNormalizer.normalize_collection(
        attack_candidates=cands,
        d3fend_countermeasures=d3fs,
        edr_events=edrs,
        siem_alerts=siems,
    )

    assert len(collection) == 4
    systems = {c.source_system for c in collection}
    assert systems == {"MITRE_ATTACK", "MITRE_D3FEND", "MOCK_EDR", "MOCK_SIEM"}

    simulated_flags = {c.is_simulated for c in collection if c.source_system in ["MOCK_EDR", "MOCK_SIEM"]}
    assert simulated_flags == {True}

    reference_flags = {c.is_simulated for c in collection if c.source_system in ["MITRE_ATTACK", "MITRE_D3FEND"]}
    assert reference_flags == {False}
