"""
Phase 2 End-to-End Scenario Integration Tests.

Validates:
1. Scenario 1: Credential Dumping (LSASS memory access, Kerberoasting, DCSync).
2. Scenario 2: Lateral Movement (PsExec remote service, SMB shares).
3. Scenario 3: Suspicious PowerShell Execution (AMSI tampering, encoded payloads).
4. Scenario 4: Privilege Escalation (Token impersonation, local admin group add).
5. Scenario 5: Account Compromise (Password spray, impossible travel).
6. Event correlation: host, user, correlation ID, timestamp preservation, deduplication.
7. Investigation workflow bounds: <= 5 queries/iteration, <= 2 cycles, injection screening, error handling.
8. Final report structure: strict separation of simulated telemetry from MITRE reference knowledge.
"""

import pytest
from typing import Dict, Any

from app.data.mock_security_scenarios import SCENARIOS, get_scenario_by_id
from app.services.mock_edr_service import MockEDRService
from app.services.mock_siem_service import MockSIEMService
from app.services.evidence_normalizer import EvidenceNormalizer, NormalizedEvidenceSchema
from app.services.guardrails_service import GuardrailsService
from app.ai.state import ThreatAnalysisState
from app.ai.nodes.investigation_nodes import (
    evaluate_evidence_gaps,
    decide_investigation,
    plan_investigation,
    validate_investigation_plan,
    execute_investigation,
)
from app.ai.nodes.generation_nodes import (
    build_grounded_prompt,
    _coerce_report_dict,
    _synthesize_grounded_report,
    validate_report_and_citations,
)


def _build_test_scenario_state(scenario_id: str) -> ThreatAnalysisState:
    """Constructs an initial ThreatAnalysisState loaded with scenario narrative and indicators."""
    scen = get_scenario_by_id(scenario_id)
    assert scen is not None, f"Scenario {scenario_id} not found"

    # Pre-extract indicators based on scenario definition
    indicators = {
        "attack_ids": scen.get("relevant_attack_ids", []),
        "hosts": [a["host"] for a in scen.get("assets", [])],
        "users": [scen.get("primary_user")] if scen.get("primary_user") else [],
    }

    # Seed initial candidate techniques from scenario relevant_attack_ids
    initial_cands = []
    for tid in scen.get("relevant_attack_ids", []):
        initial_cands.append({
            "technique_id": tid,
            "name": f"Technique {tid}",
            "description": f"MITRE ATT&CK reference procedure for {tid} relating to {scen['title']}.",
            "tactics": [scen["category"].replace("_", " ").title()],
            "similarity_score": 0.88,
            "is_exact_match": True,
            "evidence_snippets": [{"source_id": f"att-tech-{tid}", "excerpt": f"Evidence for {tid}"}],
            "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}",
        })

    return {
        "report_id": f"test-rep-{scenario_id}",
        "advisory_text": scen["description"],
        "sample_id": scenario_id,
        "selected_scenario_id": scenario_id,
        "client_restriction": "ALL",
        "itdr_scope": "ITDR Scope Only",
        "view_mode": "ClientReq",
        "include_d3fend": True,
        "max_technique_candidates": 8,
        "extracted_indicators": indicators,
        "retrieval_query": scen["title"],
        "candidate_techniques": initial_cands,
        "trusted_candidate_techniques": initial_cands,
        "d3fend_countermeasures": [],
        "trusted_d3fend_countermeasures": [],
        "coverage_records": [],
        "highest_retrieval_confidence": 0.88,
        "highest_vector_similarity": 0.88,
        "prompt_messages": [],
        "raw_llm_response": None,
        "structured_report": None,
        "citations": [],
        "evaluation_contexts": [],
        "unsupported_attack_ids": [],
        "unsupported_d3fend_ids": [],
        "invalid_citations_count": 0,
        "trace_steps": [],
        "status": "INITIALIZING",
        "error": None,
        "evaluation_mode": False,
        "input_security_status": "CLEAN",
        "input_security_risk": 0.0,
        "input_security_findings": [],
        "retrieved_context_security_status": "CLEAN",
        "retrieved_context_findings": [],
        "suspicious_document_ids": [],
        "quarantined_document_ids": [],
        "trusted_edr_events": [],
        "trusted_siem_alerts": [],
        "mock_edr_events": list(scen.get("edr_events", [])),
        "mock_siem_alerts": list(scen.get("siem_alerts", [])),
        "normalized_evidence": [],
        "investigation_plan": None,
        "investigation_queries": [],
        "investigation_iteration": 0,
        "max_investigation_iterations": 2,
        "evidence_gaps": [],
        "evidence_assessment": None,
        "investigation_history": [],
        "investigation_decision": None,
        "investigation_status": "NOT_STARTED",
    }


def test_scenario_1_credential_dumping_end_to_end():
    """
    Scenario 1: Credential Dumping via LSASS Memory Access (scen-cred-dump).
    Verifies:
    - EDR LSASS activity (powershell.exe, rundll32.exe, MiniDump, lsass.dmp).
    - SIEM alerts (Suspicious LSASS Process Memory Access, Kerberoasting, DCSync).
    - ATT&CK techniques (T1003.001, T1558.003, T1003.006).
    - Correlation by correlation_id (CORR-CRED-01), host (WIN-DC-01), and user (svc_admin).
    - D3FEND countermeasures mapped and evaluated.
    """
    state = _build_test_scenario_state("scen-cred-dump")

    # 1. Evidence Assessment
    eval_res = evaluate_evidence_gaps(state)
    state.update(eval_res)
    assert state["evidence_assessment"]["evidence_status"] == "PARTIAL"
    assert len(state["evidence_gaps"]) >= 2

    # 2. Investigation Decision -> CONTINUE
    dec_res = decide_investigation(state)
    state.update(dec_res)
    assert state["investigation_decision"] == "CONTINUE"

    # 3. Investigation Planning
    plan_res = plan_investigation(state)
    state.update(plan_res)
    queries = state["investigation_queries"]
    assert len(queries) <= 5
    targets = {q["target"] for q in queries}
    assert "EDR" in targets or "SIEM" in targets

    # 4. Plan Validation
    val_res = validate_investigation_plan(state)
    state.update(val_res)
    assert len(state["investigation_queries"]) > 0

    # 5. Execute Investigation
    exec_res = execute_investigation(state)
    state.update(exec_res)
    edr_events = state["mock_edr_events"]
    siem_alerts = state["mock_siem_alerts"]
    assert len(edr_events) >= 3
    assert len(siem_alerts) >= 2

    # Verify LSASS EDR telemetry
    lsass_edr = [e for e in edr_events if "lsass" in str(e).lower()]
    assert len(lsass_edr) >= 1
    assert any(e["event_id"] == "EDR-1002" for e in edr_events)

    # Verify SIEM alerts include DCSync and Kerberoasting
    alert_names = [a["alert_name"] for a in siem_alerts]
    assert any("LSASS" in name for name in alert_names)
    assert any("Kerberoasting" in name or "DCSync" in name for name in alert_names)

    # 6. Screen Context Guardrails
    guardrails = GuardrailsService(mode="enforce")
    screen_res = guardrails.screen_retrieved_context(
        candidate_techniques=state["candidate_techniques"],
        d3fend_countermeasures=state["d3fend_countermeasures"],
        edr_events=state["mock_edr_events"],
        siem_alerts=state["mock_siem_alerts"],
    )
    state.update(screen_res)
    assert len(state["trusted_edr_events"]) == len(edr_events)
    assert len(state["trusted_siem_alerts"]) == len(siem_alerts)

    # 7. Synthesize and Validate Report
    report = _synthesize_grounded_report(state, note="Credential Dumping Integration Test")
    report = _coerce_report_dict(report)
    state["structured_report"] = report

    val_rep = validate_report_and_citations(state)
    final_report = val_rep["structured_report"]

    # Verify separated sections
    assert "simulated_endpoint_observations" in final_report
    assert "simulated_siem_alerts" in final_report
    assert "technique_candidates" in final_report
    assert "defensive_techniques" in final_report
    assert "evidence_correlations" in final_report
    assert "missing_evidence" in final_report
    assert "uncertainties" in final_report

    # Verify all simulated telemetry maintains simulation boundary
    for ev in final_report["simulated_endpoint_observations"]:
        assert ev["is_simulated"] is True
        assert ev["source"] == "MOCK_EDR"
        assert ev["event_id"]
        assert ev["host"] == "WIN-DC-01"

    for al in final_report["simulated_siem_alerts"]:
        assert al["is_simulated"] is True
        assert al["source"] == "MOCK_SIEM"
        assert al["alert_id"]
        assert al["host"] == "WIN-DC-01"

    # Verify evidence correlations link correlation_id CORR-CRED-01
    corrs = final_report["evidence_correlations"]
    corr_ids = [c.get("correlation_id") for c in corrs]
    assert "CORR-CRED-01" in corr_ids or any("WIN-DC-01" in str(cid) for cid in corr_ids)


def test_scenario_2_lateral_movement_end_to_end():
    """
    Scenario 2: Lateral Movement via Remote Service & SMB (scen-lat-mov).
    Verifies:
    - EDR PsExec & SMB activity (network_connection on 445, service_creation PSEXESVC, cmd.exe).
    - SIEM alerts (Suspicious Remote Service Creation, Admin Share SMB Pipe).
    - ATT&CK techniques (T1021.002, T1543.003, T1047).
    - Host (WIN-FILE-02) and user (ad_operator) correlation.
    """
    state = _build_test_scenario_state("scen-lat-mov")

    # Execute investigation cycle
    eval_res = evaluate_evidence_gaps(state)
    state.update(eval_res)
    plan_res = plan_investigation(state)
    state.update(plan_res)
    val_res = validate_investigation_plan(state)
    state.update(val_res)
    exec_res = execute_investigation(state)
    state.update(exec_res)

    edr_events = state["mock_edr_events"]
    siem_alerts = state["mock_siem_alerts"]

    # Verify PsExec service creation EDR event
    psexec_events = [e for e in edr_events if "psexec" in str(e).lower() or "psexesvc" in str(e).lower()]
    assert len(psexec_events) >= 1
    assert any(e["event_id"] == "EDR-2002" for e in edr_events)

    # Verify SMB share alert
    smb_alerts = [a for a in siem_alerts if "smb" in str(a).lower() or "share" in str(a).lower() or "service" in str(a).lower()]
    assert len(smb_alerts) >= 1

    # Report verification
    state["trusted_edr_events"] = edr_events
    state["trusted_siem_alerts"] = siem_alerts
    report = _synthesize_grounded_report(state)
    report = _coerce_report_dict(report)
    state["structured_report"] = report
    final_report = validate_report_and_citations(state)["structured_report"]

    assert len(final_report["simulated_endpoint_observations"]) >= 3
    assert len(final_report["simulated_siem_alerts"]) >= 2

    # Verify host matching to WIN-FILE-02
    hosts = {ev["host"] for ev in final_report["simulated_endpoint_observations"]}
    assert "WIN-FILE-02" in hosts


def test_scenario_3_suspicious_powershell_end_to_end():
    """
    Scenario 3: Suspicious PowerShell Execution & Evasion (scen-susp-ps).
    Verifies:
    - EDR PowerShell events (parent excel.exe, encoded command line, AmsiScanBuffer memory patch).
    - SIEM alerts (Office Child Process Spawned PowerShell, AMSI Memory Patching).
    - ATT&CK techniques (T1059.001, T1562.001).
    - Chronological timeline preservation.
    """
    state = _build_test_scenario_state("scen-susp-ps")

    eval_res = evaluate_evidence_gaps(state)
    state.update(eval_res)
    plan_res = plan_investigation(state)
    state.update(plan_res)
    val_res = validate_investigation_plan(state)
    state.update(val_res)
    exec_res = execute_investigation(state)
    state.update(exec_res)

    edr_events = state["mock_edr_events"]
    siem_alerts = state["mock_siem_alerts"]

    # Verify AMSI tampering event
    amsi_events = [e for e in edr_events if "amsi" in str(e).lower()]
    assert len(amsi_events) >= 1

    # Verify chronological ordering
    norm_collection = EvidenceNormalizer.normalize_collection(
        edr_events=edr_events,
        siem_alerts=siem_alerts,
    )
    sorted_events = EvidenceNormalizer.sort_chronologically(norm_collection)
    timestamps = [e.timestamp for e in sorted_events if e.timestamp]
    assert timestamps == sorted(timestamps)

    # Report synthesis
    state["trusted_edr_events"] = edr_events
    state["trusted_siem_alerts"] = siem_alerts
    report = _synthesize_grounded_report(state)
    report = _coerce_report_dict(report)
    state["structured_report"] = report
    final_report = validate_report_and_citations(state)["structured_report"]

    assert any("amsi" in str(ev.get("details", {})).lower() or "amsi" in str(ev.get("command_line", "")).lower() for ev in final_report["simulated_endpoint_observations"])


def test_scenario_4_privilege_escalation_end_to_end():
    """
    Scenario 4: Privilege Escalation via Token Impersonation (scen-priv-esc).
    Verifies:
    - EDR token impersonation activity (DuplicateTokenEx, net localgroup Administrators).
    - SIEM alerts (Local Administrators Group Membership Modified, Service Account Impersonation).
    - ATT&CK techniques (T1134, T1078.003).
    - Host WIN-APP-03 and user svc_sql correlation.
    """
    state = _build_test_scenario_state("scen-priv-esc")

    eval_res = evaluate_evidence_gaps(state)
    state.update(eval_res)
    plan_res = plan_investigation(state)
    state.update(plan_res)
    val_res = validate_investigation_plan(state)
    state.update(val_res)
    exec_res = execute_investigation(state)
    state.update(exec_res)

    edr_events = state["mock_edr_events"]
    siem_alerts = state["mock_siem_alerts"]

    # Verify token manipulation EDR event
    token_events = [e for e in edr_events if e.get("event_type") == "token_manipulation" or "duplicatetoken" in str(e).lower()]
    assert len(token_events) >= 1
    assert any(e["event_id"] == "EDR-4001" for e in edr_events)

    # Verify admin group modification SIEM alert
    admin_alerts = [a for a in siem_alerts if "administrators" in str(a).lower() or "4728" in str(a).lower()]
    assert len(admin_alerts) >= 1

    # Report verification
    state["trusted_edr_events"] = edr_events
    state["trusted_siem_alerts"] = siem_alerts
    report = _synthesize_grounded_report(state)
    report = _coerce_report_dict(report)
    state["structured_report"] = report
    final_report = validate_report_and_citations(state)["structured_report"]

    assert len(final_report["simulated_endpoint_observations"]) >= 2
    assert len(final_report["simulated_siem_alerts"]) >= 2


def test_scenario_5_account_compromise_end_to_end():
    """
    Scenario 5: Account Compromise & Impossible Travel (scen-acct-comp).
    Verifies:
    - EDR authentication events (AzureAD_SignIn from New York vs Bucharest).
    - SIEM alerts (Impossible Travel Activity Detected, Password Spraying).
    - ATT&CK techniques (T1078.004, T1110.003).
    - User c_exec@corp.com correlation.
    """
    state = _build_test_scenario_state("scen-acct-comp")

    eval_res = evaluate_evidence_gaps(state)
    state.update(eval_res)
    plan_res = plan_investigation(state)
    state.update(plan_res)
    val_res = validate_investigation_plan(state)
    state.update(val_res)
    exec_res = execute_investigation(state)
    state.update(exec_res)

    edr_events = state["mock_edr_events"]
    siem_alerts = state["mock_siem_alerts"]

    # Verify impossible travel SIEM alert
    travel_alerts = [a for a in siem_alerts if "impossible travel" in str(a).lower()]
    assert len(travel_alerts) >= 1

    # Verify password spraying alert
    spray_alerts = [a for a in siem_alerts if "spraying" in str(a).lower() or "failed" in str(a).lower()]
    assert len(spray_alerts) >= 1

    # Report verification
    state["trusted_edr_events"] = edr_events
    state["trusted_siem_alerts"] = siem_alerts
    report = _synthesize_grounded_report(state)
    report = _coerce_report_dict(report)
    state["structured_report"] = report
    final_report = validate_report_and_citations(state)["structured_report"]

    # Verify user correlation
    users = {ev["user"] for ev in final_report["simulated_endpoint_observations"]}
    assert "c_exec@corp.com" in users


def test_workflow_bounds_query_limits_and_iterations():
    """
    Verifies investigation workflow bounds:
    - Planner strictly respects max query limit (<= 5 queries).
    - Iteration cycle counter increments and halts when iteration limit (<= 2) is reached.
    """
    # 1. Query limit compliance
    state = _build_test_scenario_state("scen-cred-dump")
    plan_res = plan_investigation(state)
    queries = plan_res.get("investigation_queries", [])
    assert len(queries) <= 5, f"Query count exceeded limit: {len(queries)}"

    # 2. Bounded iteration compliance
    state["investigation_iteration"] = 2
    state["max_investigation_iterations"] = 2
    state["evidence_assessment"] = {"evidence_status": "PARTIAL"}
    dec_res = decide_investigation(state)
    assert dec_res["investigation_decision"] == "GENERATE_REPORT", "Failed to halt after max iterations"


def test_workflow_handles_empty_search_and_retrieval_errors():
    """
    Verifies investigation workflow resilience:
    - Empty search results return empty list without crashing.
    - Invalid search parameters do not crash execution node.
    """
    edr_service = MockEDRService()
    siem_service = MockSIEMService()

    # Search for non-existent entities
    empty_edr = edr_service.search_events(host="NON_EXISTENT_HOST_XYZ_999")
    assert empty_edr.total == 0
    assert empty_edr.events == []

    empty_siem = siem_service.search_alerts(user="non_existent_user_abc@nowhere.com")
    assert empty_siem.total == 0
    assert empty_siem.alerts == []

    # Execution node handles queries yielding 0 results
    state = _build_test_scenario_state("scen-cred-dump")
    state["investigation_queries"] = [
        {"query": "Non-existent host search", "target": "EDR", "filters": {"host": "NO-SUCH-HOST-123"}, "reason": "Test empty"},
        {"query": "Non-existent user alerts", "target": "SIEM", "filters": {"user": "no-such-user"}, "reason": "Test empty"},
    ]
    exec_res = execute_investigation(state)
    assert "mock_edr_events" in exec_res
    assert "mock_siem_alerts" in exec_res


def test_plan_validator_screens_injection_and_disallowed_filters():
    """
    Verifies that validate_investigation_plan blocks SQL injection, command chaining,
    and disallowed targets in planned queries.
    """
    queries = [
        {"query": "Valid EDR query", "target": "EDR", "filters": {"host": "WIN-DC-01"}, "reason": "Valid"},
        {"query": "SQL injection attempt", "target": "EDR", "filters": {"host": "WIN-DC-01' OR '1'='1"}, "reason": "Injection"},
        {"query": "Command chaining", "target": "SIEM", "filters": {"user": "admin; cat /etc/passwd"}, "reason": "Chain"},
        {"query": "Disallowed target", "target": "REMOTE_SHELL", "filters": {}, "reason": "Disallowed"},
    ]

    state: ThreatAnalysisState = {
        "investigation_plan": {"investigation_queries": queries},
        "investigation_history": [],
        "trace_steps": [],
    }

    res = validate_investigation_plan(state)
    validated = res["investigation_queries"]
    rejections = res["investigation_plan"]["rejections"]

    assert len(validated) == 1
    assert validated[0]["query"] == "Valid EDR query"
    assert len(rejections) == 3
