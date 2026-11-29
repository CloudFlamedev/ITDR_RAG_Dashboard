import time
import datetime
import logging
import math
import re
from typing import Dict, Any, List, Optional, Set
from sqlalchemy.orm import Session, joinedload
from app.ai.state import ThreatAnalysisState
from app.ai.investigation_schemas import (
    EvidenceGapSchema,
    EvidenceAssessmentSchema,
    InvestigationQuerySchema,
    InvestigationPlanSchema,
    InvestigationDecisionSchema,
    InvestigationHistoryItemSchema,
)
from app.services.retrieval_service import RetrievalService
from app.services.mock_edr_service import MockEDRService
from app.services.mock_siem_service import MockSIEMService
from app.services.evidence_normalizer import EvidenceNormalizer
from app.models.coverage import DetectionRuleTechnique, DetectionRule
from app.db.session import SessionLocal
from app.core.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()

ATTACK_ID_PATTERN = re.compile(r"^T\d{4}(?:\.\d{3})?$")
D3FEND_ID_PATTERN = re.compile(r"^D3-[A-Z0-9]+$", re.IGNORECASE)


def validate_and_normalize_retrieval_score(raw_score: Any) -> Optional[float]:
    """
    Validates that a retrieval score conforms to the cosine similarity contract [0.0, 1.0],
    where higher indicates greater semantic similarity (1.0 = exact match, 0.0 = orthogonal/unrelated).

    RetrievalService & VectorStoreService Contract:
    - Both ATT&CK and D3FEND vector search use cosine similarity (1.0 - cosine_distance).
    - Higher values represent closer semantic alignment.
    - Missing (None), non-numeric strings, NaN, +/-inf, negative values (< 0.0), and
      out-of-range values (> 1.0) violate the contract and return None.

    Returns:
        float in [0.0, 1.0] if valid, or None if invalid.
    """
    if raw_score is None:
        return None
    try:
        val = float(raw_score)
    except (ValueError, TypeError):
        return None
    if math.isnan(val) or math.isinf(val):
        return None
    if val < 0.0 or val > 1.0:
        return None
    return val


# Regex to detect suspicious command execution, SQL injection, external script attempts, or path traversal in queries
DISALLOWED_QUERY_PATTERNS = [
    re.compile(r"\b(exec|execute|system|popen|subprocess)\b", re.IGNORECASE),
    re.compile(
        r"(\b(?:select\s+.+\s+from|drop\s+table|drop\s+database|union\s+(?:all\s+)?select|insert\s+into|delete\s+from|update\s+.+\s+set)\b|'\s*(?:or|and)\s+[\w'\"=]+|--|/\*|\*/)",
        re.IGNORECASE,
    ),
    re.compile(r"\b(https?://|ftp://|file://|gopher://|ldap://)\b", re.IGNORECASE),
    re.compile(r"\b(rm\s+-rf|curl\s+|wget\s+|chmod\s+|bash\s+-c|sh\s+-c|nc\s+-e|powershell\s+|cat\s+/)\b", re.IGNORECASE),
    re.compile(r"(\.\./|\.\.\\|/etc/|/proc/|/dev/|windows/system32)", re.IGNORECASE),
    re.compile(r"([;|<>`$]|&&)", re.IGNORECASE),
]

# Common attack tactic categories to evaluate in narratives
TACTIC_INDICATORS = {
    "persistence": [
        "persistence", "scheduled task", "schtasks", "registry run", "run keys", "startup",
        "service creation", "autorun", "wmi event subscription", "cron", "launchctl", "daemon"
    ],
    "lateral_movement": [
        "lateral movement", "pass-the-hash", "pass the hash", "pass-the-prt", "pass the prt",
        "psexec", "wmi", "winrm", "remote desktop", "rdp", "smb", "ssh", "remoting"
    ],
    "credential_access": [
        "lsass", "dump", "mimikatz", "kerberoast", "as-rep", "asrep", "dcsync", "ntds.dit",
        "credential dumping", "sam database", "passwords", "token theft", "hash extraction"
    ],
    "privilege_escalation": [
        "privilege escalation", "bypass uac", "uac bypass", "token manipulation", "getsystem",
        "esc1", "certificate abuse", "sudoers", "setuid", "cve-"
    ],
    "defense_evasion": [
        "defense evasion", "mfa bypass", "bypass mfa", "obfuscation", "unhooking", "amsi",
        "clear event logs", "disable av", "tamper protection", "session cookie", "session hijack"
    ],
    "execution": [
        "powershell", "cmd.exe", "command line", "script execution", "mshta", "rundll32",
        "cscript", "wscript", "bash", "python"
    ],
    "initial_access": [
        "initial access", "phishing", "spearphishing", "valid accounts", "compromised credentials",
        "external remote services", "vpn", "supply chain"
    ]
}


def _assess_evidence_coverage_deterministic(
    advisory_text: str,
    extracted_indicators: Dict[str, Any],
    candidate_techniques: List[Dict[str, Any]],
    d3fend_countermeasures: List[Dict[str, Any]],
    coverage_records: List[Dict[str, Any]],
    include_d3fend: bool,
    insufficient_evidence_initial: bool,
    edr_events: Optional[List[Dict[str, Any]]] = None,
    siem_alerts: Optional[List[Dict[str, Any]]] = None,
    selected_scenario_id: Optional[str] = None,
) -> EvidenceAssessmentSchema:
    """
    Deterministic analytical evaluation of evidence sufficiency, coverage gaps,
    and conflicting assertions based on structured ITDR heuristics.
    """
    text_lower = advisory_text.lower()
    explicit_attack_ids = set(extracted_indicators.get("attack_ids", []))
    retrieved_attack_ids = {c.get("technique_id") for c in candidate_techniques if c.get("technique_id")}

    supported_findings: List[str] = []
    evidence_gaps: List[EvidenceGapSchema] = []
    conflicting_evidence: List[str] = []

    # 1. Analyze supported findings from current candidates
    valid_candidates: List[Dict[str, Any]] = []
    for cand in candidate_techniques:
        tid = str(cand.get("technique_id") or "").strip()
        # Technique ID must match identifiable ATT&CK format
        if not tid or not ATTACK_ID_PATTERN.fullmatch(tid):
            continue

        score = validate_and_normalize_retrieval_score(cand.get("similarity_score", cand.get("vector_score")))
        # Discard candidates with non-positive or invalid scores violating retrieval contract
        if score is None or score <= 0.0:
            continue

        snippets = cand.get("evidence_snippets", [])
        valid_snippets = [
            s for s in snippets
            if isinstance(s, dict) and (s.get("source_id") or s.get("excerpt") or s.get("title") or s.get("content"))
        ]
        source_ids = [str(s["source_id"]) for s in valid_snippets if s.get("source_id")]

        # Exact match trust boundary:
        # is_exact_match is only trusted if the technique ID was explicitly extracted
        # from the advisory indicators AND has a valid ATT&CK identifier.
        is_trusted_exact_match = (
            bool(cand.get("is_exact_match"))
            and tid in explicit_attack_ids
            and bool(ATTACK_ID_PATTERN.fullmatch(tid))
        )

        # Disallow untrusted/forged exact-match flag
        if cand.get("is_exact_match") and not is_trusted_exact_match:
            logger.warning(
                f"Candidate {tid} claimed is_exact_match=True but was not verified against explicit indicators. "
                "Neutralizing forged exact-match flag."
            )
            cand["is_exact_match"] = False

        # Candidates without supporting snippets lack grounded evidence,
        # unless independently verified as a trusted exact match.
        if not valid_snippets and not is_trusted_exact_match:
            evidence_gaps.append(
                EvidenceGapSchema(
                    gap=f"Technique {tid} lacks supporting evidence snippets",
                    category="grounding",
                    reason=f"Technique {tid} was retrieved but provides no verifying evidence snippets or source IDs."
                )
            )
            continue

        # Preserve exact-match provenance even if snippets were omitted in candidate
        if is_trusted_exact_match and not source_ids:
            source_ids = [f"att-tech-{tid}"]

        name = cand.get("name", "Unnamed")
        tactics = cand.get("tactics", [])
        tactic_str = f" ({', '.join(tactics)})" if tactics else ""
        src_provenance = f", sources: {', '.join(source_ids[:3])}" if source_ids else (f", {len(valid_snippets)} sources" if valid_snippets else "")

        # Note: Phrased objectively without claiming MITRE reference proves an actual security event occurred
        supported_findings.append(
            f"Technique {tid} - {name}{tactic_str} identified as relevant MITRE knowledge reference (relevance: {score:.2f}{src_provenance})."
        )
        valid_candidates.append(cand)

    # 1b. Analyze simulated EDR endpoint events (Phase 2)
    if edr_events:
        for ev in edr_events:
            eid = ev.get("event_id", "EDR-UNKNOWN")
            host = ev.get("host", "UNKNOWN-HOST")
            user = ev.get("user", "UNKNOWN-USER")
            et = ev.get("event_type", "event")
            cmd = ev.get("command_line") or ev.get("process_name") or "Observed execution"
            tid = ev.get("technique_id")
            tid_s = f" [Correlating ATT&CK: {tid}]" if tid else ""
            supported_findings.append(
                f"Simulated EDR {et} event {eid} observed on {host} by {user}{tid_s}: {cmd[:120]} (Source: MOCK_EDR, is_simulated=True)."
            )

    # 1c. Analyze simulated SIEM security alerts (Phase 2)
    if siem_alerts:
        for al in siem_alerts:
            aid = al.get("alert_id", "SIEM-UNKNOWN")
            aname = al.get("alert_name", "Security Alert")
            cat = al.get("category", "detection")
            host = al.get("host", "UNKNOWN-HOST")
            user = al.get("user", "UNKNOWN-USER")
            tid = al.get("technique_id")
            tid_s = f" [Correlating ATT&CK: {tid}]" if tid else ""
            supported_findings.append(
                f"Simulated SIEM alert {aid} '{aname}' [{cat}] on {host} for user {user}{tid_s} (Source: MOCK_SIEM, is_simulated=True)."
            )

    # 2. Check explicit technique indicators from advisory
    for explicit_id in sorted(explicit_attack_ids):
        if explicit_id not in retrieved_attack_ids:
            evidence_gaps.append(
                EvidenceGapSchema(
                    gap=f"Explicit ATT&CK technique {explicit_id} lacks full retrieval context",
                    category="explicit_technique",
                    reason=f"The advisory explicitly mentions {explicit_id}, but the vector index has not admitted it with high confidence."
                )
            )

    # 3. Check tactic coverage against mentioned concepts in narrative
    covered_tactics: Set[str] = set()
    for cand in valid_candidates:
        for tac in cand.get("tactics", []):
            covered_tactics.add(tac.lower().replace(" ", "_"))

    for tactic_category, keywords in TACTIC_INDICATORS.items():
        is_mentioned = any(kw in text_lower for kw in keywords)
        if is_mentioned:
            is_covered = any(
                tactic_category in tac or tac in tactic_category
                for tac in covered_tactics
            )
            if not is_covered:
                is_covered = any(
                    any(kw in (c.get("name", "") + " " + c.get("description", "")).lower() for kw in keywords[:3])
                    for c in valid_candidates
                )

            if not is_covered:
                evidence_gaps.append(
                    EvidenceGapSchema(
                        gap=f"{tactic_category.replace('_', ' ').title()} evidence missing",
                        category=tactic_category,
                        reason=f"The advisory narrative describes {tactic_category.replace('_', ' ')} activity, but no retrieved candidate covers this tactic."
                    )
                )

    # 4. Check D3FEND countermeasure coverage when enabled using actual retrieved mappings
    if include_d3fend and valid_candidates:
        if not d3fend_countermeasures:
            evidence_gaps.append(
                EvidenceGapSchema(
                    gap="D3FEND defensive countermeasures missing",
                    category="countermeasures",
                    reason="Identified ATT&CK techniques lack mapped defensive countermeasure recommendations."
                )
            )
        else:
            valid_d3fend = [
                d for d in d3fend_countermeasures
                if isinstance(d, dict) and d.get("d3fend_id") and D3FEND_ID_PATTERN.fullmatch(str(d.get("d3fend_id")).strip())
            ]
            if not valid_d3fend:
                evidence_gaps.append(
                    EvidenceGapSchema(
                        gap="Valid D3FEND defensive countermeasures missing",
                        category="countermeasures",
                        reason="Retrieved defensive countermeasures lack verifiable D3FEND taxonomy identifiers."
                    )
                )

    # 4b. Check simulated EDR and SIEM telemetry coverage (Phase 2)
    has_hosts = bool(extracted_indicators.get("hosts"))
    has_users = bool(extracted_indicators.get("users"))
    is_scenario = bool(selected_scenario_id)

    if has_hosts or has_users or is_scenario:
        has_process_or_cred_intel = any(
            kw in text_lower for kw in ["powershell", "cmd.exe", "lsass", "dump", "process", "execution", "script", "mimikatz", "rundll32", "psexec", "token"]
        ) or any(
            c.get("technique_id") in ["T1003.001", "T1003.006", "T1059.001", "T1021.002", "T1134", "T1543.003", "T1562.001"]
            for c in valid_candidates
        )
        if has_process_or_cred_intel and not edr_events and (has_hosts or is_scenario):
            evidence_gaps.append(
                EvidenceGapSchema(
                    gap="Missing endpoint execution evidence from EDR",
                    category="endpoint_telemetry",
                    reason="Advisory describes process execution, memory access, or script activity, but no simulated EDR events have been retrieved to corroborate activity.",
                )
            )

        has_auth_or_lateral_intel = any(
            kw in text_lower for kw in ["logon", "login", "authentication", "credential", "lateral", "ticket", "kerberos", "spraying", "travel", "mfa"]
        ) or any(
            c.get("technique_id") in ["T1078", "T1078.003", "T1078.004", "T1110.003", "T1558.003", "T1021.002"]
            for c in valid_candidates
        )
        if has_auth_or_lateral_intel and not siem_alerts and (has_users or has_hosts or is_scenario):
            evidence_gaps.append(
                EvidenceGapSchema(
                    gap="Missing correlation security alerts from SIEM",
                    category="security_alert",
                    reason="Advisory describes authentication anomalies, credential abuse, or lateral movement, but no simulated SIEM alerts have been correlated.",
                )
            )

    # 5. Check conflicting evidence (distinguished from missing evidence)
    is_cloud_only = ("azure" in text_lower or "okta" in text_lower or "aws" in text_lower) and not any(k in text_lower for k in ["domain controller", "active directory", "dc-", "on-prem", "hybrid"])
    has_onprem_only = any("active directory" in (c.get("name", "") + " " + c.get("description", "")).lower() for c in valid_candidates) and not any("cloud" in (c.get("name", "") + " " + c.get("description", "")).lower() for c in valid_candidates)
    if is_cloud_only and has_onprem_only and len(valid_candidates) > 3:
        conflicting_evidence.append(
            "Advisory describes cloud-only identity scope, but retrieved candidates focus primarily on on-premises Active Directory."
        )

    has_dc_ad = any(k in text_lower for k in ["domain controller", "active directory", "dc-", "kerberos", "dcsync"])
    mobile_only = bool(valid_candidates) and all(
        any(m in (c.get("name", "") + " " + c.get("description", "")).lower() for m in ["android", "ios", "mobile", "gps", "location tracking"])
        for c in valid_candidates
    )
    if has_dc_ad and mobile_only:
        conflicting_evidence.append(
            "Advisory describes Windows Active Directory domain compromise, but retrieved candidates are mobile/device-only techniques."
        )

    # 6. Determine overall evidence status
    has_security_keywords = any(kw in text_lower for kw in ["attack", "compromise", "malware", "adversary", "threat", "credentials", "token", "injection", "privilege", "bypass", "exploit", "cisa", "apt", "breach"])
    is_benign_operational = not has_security_keywords and len(explicit_attack_ids) == 0 and len(valid_candidates) == 0

    if is_benign_operational or (insufficient_evidence_initial and len(valid_candidates) == 0 and not has_security_keywords) or (len(valid_candidates) == 0 and not has_security_keywords and not explicit_attack_ids):
        evidence_status = "INSUFFICIENT"
        assessment_reason = "Submitted advisory does not contain recognized identity threat telemetry or MITRE technique indicators."
        evidence_gaps = []  # No gaps to investigate for non-security queries
    elif conflicting_evidence:
        evidence_status = "CONFLICTING"
        assessment_reason = f"Detected {len(conflicting_evidence)} conflicting assertions requiring human security review."
    elif not valid_candidates or not supported_findings:
        evidence_status = "INSUFFICIENT"
        assessment_reason = "No candidate techniques have been retrieved above confidence threshold with grounded evidence."
    elif evidence_gaps:
        evidence_status = "PARTIAL"
        assessment_reason = f"Current context partially supports observed threat activity; {len(evidence_gaps)} evidence gaps identified."
    else:
        evidence_status = "SUFFICIENT"
        assessment_reason = "Retrieved ATT&CK and D3FEND context provides grounded knowledge references matching observed indicators."

    return EvidenceAssessmentSchema(
        evidence_status=evidence_status,
        evidence_gaps=evidence_gaps,
        supported_findings=supported_findings,
        conflicting_evidence=conflicting_evidence,
        assessment_reason=assessment_reason,
    )


# ==============================================================================
# Node 1: evaluate_evidence_gaps
# ==============================================================================

def evaluate_evidence_gaps(state: ThreatAnalysisState) -> Dict[str, Any]:
    """
    Evidence Assessment Agent:
    Reviews retrieved ATT&CK context, D3FEND countermeasures, and internal coverage
    against the advisory narrative to identify supported findings, knowledge gaps,
    and conflicting assertions.
    """
    start = time.perf_counter()

    advisory_text = state.get("advisory_text", "")
    extracted_indicators = state.get("extracted_indicators", {})
    candidates = state.get("trusted_candidate_techniques", state.get("candidate_techniques", []))
    d3fend = state.get("trusted_d3fend_countermeasures", state.get("d3fend_countermeasures", []))
    coverage = state.get("coverage_records", [])
    include_d3fend = state.get("include_d3fend", True)
    insufficient_evidence_initial = state.get("insufficient_evidence", False)

    edr_events = state.get("trusted_edr_events", state.get("mock_edr_events", []))
    siem_alerts = state.get("trusted_siem_alerts", state.get("mock_siem_alerts", []))

    assessment = _assess_evidence_coverage_deterministic(
        advisory_text=advisory_text,
        extracted_indicators=extracted_indicators,
        candidate_techniques=candidates,
        d3fend_countermeasures=d3fend,
        coverage_records=coverage,
        include_d3fend=include_d3fend,
        insufficient_evidence_initial=insufficient_evidence_initial,
        edr_events=edr_events,
        siem_alerts=siem_alerts,
        selected_scenario_id=state.get("selected_scenario_id"),
    )

    normalized_ev = EvidenceNormalizer.normalize_collection(
        attack_candidates=candidates,
        d3fend_countermeasures=d3fend,
        edr_events=edr_events,
        siem_alerts=siem_alerts,
    )

    assessment_dict = assessment.model_dump()

    trace_step = {
        "step_name": "evaluate_evidence_gaps",
        "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "status": "SUCCESS",
        "duration_ms": round((time.perf_counter() - start) * 1000, 2),
        "metadata": {
            "evidence_status": assessment.evidence_status,
            "gaps_count": len(assessment.evidence_gaps),
            "supported_findings_count": len(assessment.supported_findings),
            "conflicting_count": len(assessment.conflicting_evidence),
            "assessment_reason": assessment.assessment_reason,
            "iteration": state.get("investigation_iteration", 0),
        },
        "error": None,
    }

    return {
        "evidence_assessment": assessment_dict,
        "evidence_gaps": [g.model_dump() for g in assessment.evidence_gaps],
        "normalized_evidence": [e.model_dump() for e in normalized_ev],
        "investigation_status": assessment.evidence_status,
        "trace_steps": state.get("trace_steps", []) + [trace_step],
    }


# ==============================================================================
# Node 2: decide_investigation
# ==============================================================================

def decide_investigation(state: ThreatAnalysisState) -> Dict[str, Any]:
    """
    Investigation Decision Component:
    Evaluates evidence assessment and iteration limits to decide between:
    - CONTINUE: Evidence gaps exist and iteration limit has not been reached.
    - GENERATE_REPORT: Evidence is sufficient or iteration limit reached with usable findings.
    - NEEDS_HUMAN_REVIEW: Significant conflicting evidence or security policy trigger.
    - STOP: Max iterations reached with zero evidence or non-security query.
    """
    start = time.perf_counter()

    assessment = state.get("evidence_assessment") or {}
    evidence_status = assessment.get("evidence_status", "INSUFFICIENT")
    evidence_gaps = state.get("evidence_gaps", [])
    candidates = state.get("candidate_techniques", [])
    iteration = state.get("investigation_iteration", 0)
    max_iterations = state.get("max_investigation_iterations", 2)

    decision = "STOP"
    reason = "Default stop"

    if settings.guardrails_enforce and (
        state.get("retrieved_context_security_status") == "BLOCKED"
        or state.get("input_security_status") == "BLOCKED"
    ):
        decision = "NEEDS_HUMAN_REVIEW"
        reason = "Security guardrail blocked context or input; diverted to human security review."
    elif evidence_status == "CONFLICTING":
        decision = "NEEDS_HUMAN_REVIEW"
        reason = "Significant conflicting evidence detected across retrieved knowledge sources requiring human review."
    elif evidence_status == "INSUFFICIENT" and not candidates:
        decision = "STOP"
        reason = "No candidate techniques found; narrative does not match MITRE ITDR threat knowledge."
    elif evidence_status == "SUFFICIENT":
        decision = "GENERATE_REPORT"
        reason = "Evidence is sufficiently grounded with verified MITRE technique coverage."
    elif evidence_status == "PARTIAL":
        if iteration < max_iterations and evidence_gaps:
            decision = "CONTINUE"
            reason = f"Evidence gaps remain ({len(evidence_gaps)} identified); proceeding to investigation cycle {iteration + 1} of {max_iterations}."
        elif iteration >= max_iterations:
            decision = "GENERATE_REPORT" if candidates else "STOP"
            reason = f"Maximum investigation iterations ({max_iterations}) reached. " + (
                "Proceeding to report generation with available partial evidence and noting unresolved gaps."
                if candidates else "Halting investigation as insufficient evidence remains."
            )
        else:
            decision = "GENERATE_REPORT" if candidates else "STOP"
            reason = "No further targeted queries can be generated from remaining gaps."
    else:
        if iteration >= max_iterations:
            decision = "GENERATE_REPORT" if candidates else "STOP"
            reason = f"Reached iteration limit ({max_iterations})."
        elif evidence_gaps:
            decision = "CONTINUE"
            reason = f"Attempting follow-up investigation for {len(evidence_gaps)} gaps."
        else:
            decision = "GENERATE_REPORT" if candidates else "STOP"
            reason = "Finalizing decision."

    # Compute confidence safely from candidate similarity scores adhering to retrieval contract
    valid_scores = [
        score
        for c in candidates
        if c.get("technique_id")
        for score in [validate_and_normalize_retrieval_score(c.get("similarity_score", c.get("vector_score")))]
        if score is not None
    ]
    conf = max(valid_scores, default=0.0)

    decision_model = InvestigationDecisionSchema(
        decision=decision,
        reason=reason,
        iteration=iteration,
        max_iterations=max_iterations,
        confidence_score=round(conf, 4),
    )

    trace_step = {
        "step_name": "decide_investigation",
        "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "status": "SUCCESS",
        "duration_ms": round((time.perf_counter() - start) * 1000, 2),
        "metadata": decision_model.model_dump(),
        "error": None,
    }

    return {
        "investigation_decision": decision,
        "investigation_status": decision,
        "trace_steps": state.get("trace_steps", []) + [trace_step],
    }


# ==============================================================================
# Node 3: plan_investigation
# ==============================================================================

def plan_investigation(state: ThreatAnalysisState) -> Dict[str, Any]:
    """
    Investigation Planning Agent:
    Formulates targeted follow-up retrieval queries based on identified evidence gaps.
    Strictly restricts targets to ATTACK and D3FEND without accessing external systems.
    """
    start = time.perf_counter()

    evidence_gaps = state.get("evidence_gaps", [])
    extracted_indicators = state.get("extracted_indicators", {})
    history = state.get("investigation_history", [])
    iteration = state.get("investigation_iteration", 0) + 1

    # Extract previously executed queries across all history to avoid repeating searches
    executed_queries: Set[str] = set()
    for h in history:
        for q in h.get("queries_executed", []):
            if isinstance(q, str):
                executed_queries.add(" ".join(q.split()).lower())
        for q_obj in h.get("queries", []) or []:
            if isinstance(q_obj, dict) and q_obj.get("query"):
                executed_queries.add(" ".join(str(q_obj["query"]).split()).lower())

    planned_queries: List[InvestigationQuerySchema] = []

    hosts = extracted_indicators.get("hosts", [])
    users = extracted_indicators.get("users", [])
    target_env = "Active Directory" if any("dc-" in h.lower() for h in hosts) else "identity systems"
    target_host = hosts[0] if hosts else None
    target_user = users[0] if users else None

    for gap in evidence_gaps:
        category = gap.get("category", "")
        gap_desc = gap.get("gap", "")

        if category == "countermeasures":
            cand_names = [c.get("name", "") for c in state.get("candidate_techniques", [])[:3]]
            cand_str = " ".join(cand_names) if cand_names else "identity threat defense"
            q_text = f"MITRE D3FEND countermeasures for {cand_str}"[:120].strip()
            q_norm = " ".join(q_text.split()).lower()
            if q_norm not in executed_queries:
                planned_queries.append(
                    InvestigationQuerySchema(
                        query=q_text,
                        target="D3FEND",
                        reason=f"Address countermeasure gap: {gap_desc}",
                    )
                )
                executed_queries.add(q_norm)
        elif category == "endpoint_telemetry":
            q_text = f"Endpoint telemetry for {target_host or 'workstations'} process execution"[:120].strip()
            q_norm = " ".join(q_text.split()).lower()
            filters = {"event_type": "process_execution"}
            if target_host:
                filters["host"] = target_host
            if q_norm not in executed_queries:
                planned_queries.append(
                    InvestigationQuerySchema(
                        query=q_text,
                        target="EDR",
                        reason=f"Retrieve endpoint telemetry: {gap_desc}",
                        filters=filters,
                    )
                )
                executed_queries.add(q_norm)
        elif category == "security_alert":
            q_text = f"SIEM security alerts for {target_user or 'identity accounts'} credential activity"[:120].strip()
            q_norm = " ".join(q_text.split()).lower()
            filters = {"severity": "HIGH,CRITICAL"}
            if target_user:
                filters["user"] = target_user
            if target_host:
                filters["host"] = target_host
            if q_norm not in executed_queries:
                planned_queries.append(
                    InvestigationQuerySchema(
                        query=q_text,
                        target="SIEM",
                        reason=f"Correlate SIEM alerts: {gap_desc}",
                        filters=filters,
                    )
                )
                executed_queries.add(q_norm)
        elif category == "explicit_technique":
            m = re.search(r"\b(T\d{4}(?:\.\d{3})?)\b", gap_desc)
            if m:
                tid = m.group(1)
                q_text = f"MITRE ATT&CK technique {tid} procedures and detection"
                q_norm = " ".join(q_text.split()).lower()
                if q_norm not in executed_queries:
                    planned_queries.append(
                        InvestigationQuerySchema(
                            query=q_text,
                            target="ATTACK",
                            reason=f"Retrieve explicit indicator context for {tid}",
                        )
                    )
                    executed_queries.add(q_norm)
        else:
            tactic_name = category.replace("_", " ")
            q_text = f"{target_env} {tactic_name} techniques in identity environments"[:120].strip()
            q_norm = " ".join(q_text.split()).lower()
            if q_norm not in executed_queries:
                planned_queries.append(
                    InvestigationQuerySchema(
                        query=q_text,
                        target="ATTACK",
                        reason=f"Targeted search for missing {tactic_name} evidence",
                    )
                )
                executed_queries.add(q_norm)

        if len(planned_queries) >= 5:
            break

    plan_rationale = (
        f"Generated {len(planned_queries)} targeted follow-up queries for cycle {iteration} "
        f"addressing {len(evidence_gaps)} evidence gaps."
    )

    plan = InvestigationPlanSchema(
        investigation_queries=planned_queries,
        plan_rationale=plan_rationale,
        plan_reason=plan_rationale,
        iteration=iteration,
        cycle_number=iteration,
        is_valid=len(planned_queries) > 0,
        validated=False,
    )

    plan_dict = plan.model_dump()
    plan_dict["cycle_number"] = iteration
    plan_dict["plan_reason"] = plan_rationale
    plan_dict["is_valid"] = len(planned_queries) > 0

    trace_step = {
        "step_name": "plan_investigation",
        "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "status": "SUCCESS",
        "duration_ms": round((time.perf_counter() - start) * 1000, 2),
        "metadata": {
            "planned_queries_count": len(planned_queries),
            "plan_rationale": plan_rationale,
            "cycle": iteration,
        },
        "error": None,
    }

    return {
        "investigation_plan": plan_dict,
        "investigation_queries": [q.model_dump() for q in planned_queries],
        "trace_steps": state.get("trace_steps", []) + [trace_step],
    }


# ==============================================================================
# Node 4: validate_investigation_plan
# ==============================================================================

def validate_investigation_plan(state: ThreatAnalysisState) -> Dict[str, Any]:
    """
    Investigation Plan Validation Component:
    Validates query structure via Pydantic, restricts allowed targets strictly to
    ATTACK / D3FEND, enforces maximum count (<=5), verifies length constraints (3-300),
    deduplicates against plan & history, and blocks disallowed execution or SQL injection syntax.
    """
    start = time.perf_counter()

    plan = state.get("investigation_plan") or {}
    raw_queries = plan.get("investigation_queries") or state.get("investigation_queries") or []
    history = state.get("investigation_history", [])

    # Extract previously executed queries across all history to reject duplicates
    previously_executed: Set[str] = set()
    for h in history:
        for q in h.get("queries_executed", []):
            if isinstance(q, str):
                previously_executed.add(" ".join(q.split()).lower())
        for q_obj in h.get("queries", []) or []:
            if isinstance(q_obj, dict) and q_obj.get("query"):
                previously_executed.add(" ".join(str(q_obj["query"]).split()).lower())

    validated_queries: List[Dict[str, Any]] = []
    rejected_queries: List[Dict[str, Any]] = []
    seen_in_plan: Set[str] = set()
    security_rejected_flag = False

    for item in raw_queries:
        # Pydantic schema validation
        try:
            if isinstance(item, InvestigationQuerySchema):
                q_model = item
            elif isinstance(item, dict):
                q_model = InvestigationQuerySchema(**item)
            else:
                rejected_queries.append({"item": str(item), "reason": "Query must be a valid InvestigationQuery object or dictionary"})
                continue
        except Exception as val_err:
            rejected_queries.append({"item": str(item), "reason": f"Pydantic schema validation error: {str(val_err)}"})
            continue

        query_str = q_model.query.strip()
        query_norm = " ".join(query_str.split()).lower()
        target = q_model.target.strip().upper()
        reason = q_model.reason.strip()

        # 1. Allowed targets validation (strictly ATTACK, D3FEND, EDR, or SIEM)
        if target not in ["ATTACK", "D3FEND", "EDR", "SIEM"]:
            rejected_queries.append({
                "query": query_str,
                "target": target,
                "reason": f"Disallowed target '{target}'. Allowed targets are strictly ATTACK, D3FEND, EDR, or SIEM.",
                "category": "validation",
            })
            continue

        # 2. Length limits validation (3 - 300 characters)
        if len(query_str) < 3 or len(query_str) > 300:
            rejected_queries.append({
                "query": query_str,
                "target": target,
                "reason": f"Query length {len(query_str)} out of bounds (3-300 characters).",
                "category": "validation",
            })
            continue

        # 2b. Filters validation
        filters = getattr(q_model, "filters", None)
        if filters is not None and not isinstance(filters, dict):
            rejected_queries.append({
                "query": query_str,
                "target": target,
                "reason": "Filters must be a valid dictionary of key-value pairs.",
                "category": "validation",
            })
            continue

        filters_dict = filters or {}
        filter_violation = False
        for fk, fv in filters_dict.items():
            filter_check_str = f"{fk} {fv}"
            if any(pat.search(filter_check_str) for pat in DISALLOWED_QUERY_PATTERNS):
                filter_violation = True
                break

        if filter_violation:
            security_rejected_flag = True
            rejected_queries.append({
                "query": query_str,
                "target": target,
                "reason": "Filter key or value contained disallowed execution, SQL, URL, or shell syntax.",
                "category": "security_violation",
            })
            continue

        # 3. Security & Injection validation
        has_disallowed = any(pat.search(query_str) for pat in DISALLOWED_QUERY_PATTERNS)
        if has_disallowed:
            security_rejected_flag = True
            rejected_queries.append({
                "query": query_str,
                "target": target,
                "reason": "Query contained disallowed execution, SQL, URL, file access, or shell syntax.",
                "category": "security_violation",
            })
            continue

        # 4. Reject previously executed queries (whitespace & case normalized)
        if query_norm in previously_executed:
            rejected_queries.append({
                "query": query_str,
                "target": target,
                "reason": "Query was already executed in a previous investigation cycle.",
                "category": "duplicate",
            })
            continue

        # 5. Reject duplicates within the current plan (whitespace & case normalized)
        norm_key = f"{target}:{query_norm}"
        if norm_key in seen_in_plan:
            rejected_queries.append({
                "query": query_str,
                "target": target,
                "reason": "Duplicate query within the current plan.",
                "category": "duplicate",
            })
            continue
        seen_in_plan.add(norm_key)

        # 6. Maximum 5 queries cap per investigation cycle
        if len(validated_queries) >= 5:
            rejected_queries.append({
                "query": query_str,
                "target": target,
                "reason": "Exceeded maximum 5 queries limit per investigation cycle.",
                "category": "capacity",
            })
            continue

        validated_queries.append({
            "query": query_str,
            "target": target,
            "reason": reason,
            "filters": filters_dict,
        })

    updated_plan = dict(plan)
    updated_plan["investigation_queries"] = validated_queries
    updated_plan["validated"] = True
    updated_plan["is_valid"] = len(validated_queries) > 0
    updated_plan["rejected_count"] = len(rejected_queries)
    updated_plan["validated_count"] = len(validated_queries)
    updated_plan["rejections"] = rejected_queries
    updated_plan["security_rejected"] = security_rejected_flag
    updated_plan["security_rejected_count"] = sum(1 for r in rejected_queries if r.get("category") == "security_violation")
    updated_plan["ordinary_rejected_count"] = sum(1 for r in rejected_queries if r.get("category") != "security_violation")

    trace_step = {
        "step_name": "validate_investigation_plan",
        "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "status": "SUCCESS",
        "duration_ms": round((time.perf_counter() - start) * 1000, 2),
        "metadata": {
            "validated_queries_count": len(validated_queries),
            "rejected_queries_count": len(rejected_queries),
            "security_rejected": security_rejected_flag,
            "security_rejected_count": updated_plan["security_rejected_count"],
            "ordinary_rejected_count": updated_plan["ordinary_rejected_count"],
            "rejections": rejected_queries,
            "is_valid": len(validated_queries) > 0,
        },
        "error": None,
    }

    return {
        "investigation_plan": updated_plan,
        "investigation_queries": validated_queries,
        "trace_steps": state.get("trace_steps", []) + [trace_step],
    }


# ==============================================================================
# Node 5: execute_investigation
# ==============================================================================

def execute_investigation(state: ThreatAnalysisState) -> Dict[str, Any]:
    """
    Targeted Retrieval Execution Component:
    Executes validated follow-up queries against the existing ATT&CK and D3FEND
    retrieval services, deduplicates results, updates detection coverage records,
    and logs an investigation history entry.
    """
    start = time.perf_counter()

    queries = state.get("investigation_queries", [])
    current_candidates = list(state.get("candidate_techniques", []))
    current_d3fend = list(state.get("d3fend_countermeasures", []))
    current_edr = list(state.get("mock_edr_events", []))
    current_siem = list(state.get("mock_siem_alerts", []))
    max_iterations = state.get("max_investigation_iterations", 2)
    current_iteration = min(state.get("investigation_iteration", 0) + 1, max_iterations)

    if not queries:
        logger.warning("execute_investigation invoked with empty query list. Skipping retrieval execution.")
        trace_step = {
            "step_name": "execute_investigation",
            "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "status": "SKIPPED",
            "duration_ms": 0.0,
            "metadata": {"reason": "No validated queries to execute"},
            "error": None,
        }
        return {
            "candidate_techniques": current_candidates,
            "d3fend_countermeasures": current_d3fend,
            "mock_edr_events": current_edr,
            "mock_siem_alerts": current_siem,
            "investigation_iteration": state.get("investigation_iteration", 0),
            "trace_steps": state.get("trace_steps", []) + [trace_step],
        }

    existing_attack_ids = {c["technique_id"]: idx for idx, c in enumerate(current_candidates) if c.get("technique_id")}
    existing_d3fend_ids = {d["d3fend_id"] for d in current_d3fend if d.get("d3fend_id")}
    existing_edr_ids = {e.get("event_id") for e in current_edr if isinstance(e, dict) and e.get("event_id")}
    existing_siem_ids = {a.get("alert_id") for a in current_siem if isinstance(a, dict) and a.get("alert_id")}

    new_attack_added = 0
    new_d3fend_added = 0
    new_edr_added = 0
    new_siem_added = 0
    executed_query_strings: List[str] = []

    db: Session = SessionLocal()
    try:
        retriever = RetrievalService(db)

        for q in queries:
            q_text = q.get("query", "")
            target = q.get("target", "ATTACK")
            executed_query_strings.append(q_text)

            if target == "ATTACK":
                try:
                    ret_res = retriever.retrieve(
                        advisory_text=q_text,
                        max_candidates=4,
                        include_d3fend=False,
                    )
                except Exception as ret_err:
                    logger.warning(f"Error executing ATT&CK follow-up query '{q_text}': {ret_err}")
                    ret_res = {"candidates": []}

                for cand in ret_res.get("candidates", []):
                    tid = cand.get("technique_id")
                    if not tid:
                        continue
                    if tid in existing_attack_ids:
                        idx = existing_attack_ids[tid]
                        existing = current_candidates[idx]
                        cand_sim = validate_and_normalize_retrieval_score(cand.get("similarity_score")) or 0.0
                        cand_vec = validate_and_normalize_retrieval_score(cand.get("vector_score")) or 0.0
                        existing_sim = validate_and_normalize_retrieval_score(existing.get("similarity_score")) or 0.0
                        existing_vec = validate_and_normalize_retrieval_score(existing.get("vector_score")) or 0.0
                        existing["similarity_score"] = max(existing_sim, cand_sim)
                        existing["vector_score"] = max(existing_vec, cand_vec)
                        seen_sources = {snip.get("source_id") for snip in existing.get("evidence_snippets", []) if isinstance(snip, dict)}
                        for snip in cand.get("evidence_snippets", []):
                            if isinstance(snip, dict) and snip.get("source_id") not in seen_sources and len(existing.get("evidence_snippets", [])) < 6:
                                existing.setdefault("evidence_snippets", []).append(snip)
                                seen_sources.add(snip.get("source_id"))
                    else:
                        cand_copy = dict(cand)
                        cand_copy["investigation_iteration"] = current_iteration
                        current_candidates.append(cand_copy)
                        existing_attack_ids[tid] = len(current_candidates) - 1
                        new_attack_added += 1

            elif target == "D3FEND":
                try:
                    cand_ids = list(existing_attack_ids.keys())
                    d3f_res = retriever._retrieve_d3fend_countermeasures(
                        query_text=q_text,
                        candidate_technique_ids=cand_ids,
                        explicit_d3fend_ids=[],
                    )
                except Exception as d3f_err:
                    logger.warning(f"Error executing D3FEND follow-up query '{q_text}': {d3f_err}")
                    d3f_res = []

                for d3f in d3f_res:
                    did = d3f.get("d3fend_id")
                    if did and did not in existing_d3fend_ids:
                        current_d3fend.append(d3f)
                        existing_d3fend_ids.add(did)
                        new_d3fend_added += 1

            elif target == "EDR":
                try:
                    edr_service = MockEDRService()
                    q_filters = q.get("filters") or {}
                    edr_res = edr_service.search_events(
                        query=q_text,
                        host=q_filters.get("host"),
                        user=q_filters.get("user"),
                        event_type=q_filters.get("event_type"),
                        limit=5,
                    )
                    for ev in edr_res.events:
                        ev_dict = ev.model_dump()
                        eid = ev_dict.get("event_id")
                        if eid and eid not in existing_edr_ids:
                            current_edr.append(ev_dict)
                            existing_edr_ids.add(eid)
                            new_edr_added += 1
                except Exception as edr_err:
                    logger.warning(f"Error executing EDR follow-up query '{q_text}': {edr_err}")

            elif target == "SIEM":
                try:
                    siem_service = MockSIEMService()
                    q_filters = q.get("filters") or {}
                    siem_res = siem_service.search_alerts(
                        query=q_text,
                        host=q_filters.get("host"),
                        user=q_filters.get("user"),
                        category=q_filters.get("category"),
                        severity=q_filters.get("severity"),
                        limit=5,
                    )
                    for al in siem_res.alerts:
                        al_dict = al.model_dump()
                        aid = al_dict.get("alert_id")
                        if aid and aid not in existing_siem_ids:
                            current_siem.append(al_dict)
                            existing_siem_ids.add(aid)
                            new_siem_added += 1
                except Exception as siem_err:
                    logger.warning(f"Error executing SIEM follow-up query '{q_text}': {siem_err}")

        # Re-evaluate active detection coverage for updated candidate set
        coverage_assessments = []
        all_target_tids = set(existing_attack_ids.keys())
        for tid in list(all_target_tids):
            if "." in tid:
                all_target_tids.add(tid.split(".")[0])

        all_mappings = (
            db.query(DetectionRuleTechnique)
            .options(joinedload(DetectionRuleTechnique.rule))
            .join(DetectionRule)
            .filter(DetectionRuleTechnique.technique_external_id.in_(all_target_tids))
            .filter(DetectionRule.enabled.is_(True))
            .all()
        )

        mappings_by_tid: Dict[str, List[DetectionRuleTechnique]] = {}
        for m in all_mappings:
            mappings_by_tid.setdefault(m.technique_external_id, []).append(m)

        for cand in current_candidates:
            tid = cand.get("technique_id")
            if not tid:
                continue
            direct_maps = mappings_by_tid.get(tid, [])
            parent_maps = mappings_by_tid.get(tid.split(".")[0], []) if "." in tid else []
            combined_mappings = direct_maps + [m for m in parent_maps if m not in direct_maps]

            tools = sorted(list(set(m.rule.tool for m in combined_mappings if m.rule)))
            rule_count = len(combined_mappings)
            status = "covered" if rule_count > 0 else "exposed"
            gap_summary = None if rule_count > 0 else f"No active detection rules mapped to {tid}"

            coverage_assessments.append({
                "technique_id": tid,
                "status": status,
                "active_rules_count": rule_count,
                "mapped_tools": tools,
                "gap_summary": gap_summary,
            })

    finally:
        db.close()

    duration = round((time.perf_counter() - start) * 1000, 2)

    normalized_ev = EvidenceNormalizer.normalize_collection(
        attack_candidates=current_candidates,
        d3fend_countermeasures=current_d3fend,
        edr_events=current_edr,
        siem_alerts=current_siem,
    )

    history_item = InvestigationHistoryItemSchema(
        iteration=current_iteration,
        decision=state.get("investigation_decision") or "CONTINUE",
        queries_executed=executed_query_strings,
        new_attack_candidates_count=new_attack_added,
        new_d3fend_count=new_d3fend_added,
        new_edr_events_count=new_edr_added,
        new_siem_alerts_count=new_siem_added,
        evidence_status_before=(state.get("evidence_assessment") or {}).get("evidence_status", "UNKNOWN"),
        evidence_status_after="IN_PROGRESS",
        duration_ms=duration,
        # Bidirectional aliases for UI consistency
        queries=[{"query": q.get("query"), "target": q.get("target"), "reason": q.get("reason"), "filters": q.get("filters", {})} for q in queries],
        new_candidates_added=new_attack_added,
        new_d3fend_added=new_d3fend_added,
    )

    hist_dict = history_item.model_dump()
    hist_dict["new_candidates_added"] = new_attack_added
    hist_dict["new_d3fend_added"] = new_d3fend_added
    hist_dict["queries"] = [{"query": q.get("query"), "target": q.get("target"), "reason": q.get("reason"), "filters": q.get("filters", {})} for q in queries]

    updated_history = list(state.get("investigation_history", [])) + [hist_dict]

    trace_step = {
        "step_name": "execute_investigation",
        "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "status": "SUCCESS",
        "duration_ms": duration,
        "metadata": {
            "cycle": current_iteration,
            "queries_executed": len(queries),
            "new_attack_candidates_added": new_attack_added,
            "new_d3fend_countermeasures_added": new_d3fend_added,
            "new_edr_events_added": new_edr_added,
            "new_siem_alerts_added": new_siem_added,
            "total_candidates": len(current_candidates),
            "total_d3fend": len(current_d3fend),
            "total_edr_events": len(current_edr),
            "total_siem_alerts": len(current_siem),
        },
        "error": None,
    }

    return {
        "candidate_techniques": current_candidates,
        "d3fend_countermeasures": current_d3fend,
        "mock_edr_events": current_edr,
        "mock_siem_alerts": current_siem,
        "normalized_evidence": [e.model_dump() for e in normalized_ev],
        "coverage_records": coverage_assessments,
        "investigation_iteration": current_iteration,
        "investigation_history": updated_history,
        "trace_steps": state.get("trace_steps", []) + [trace_step],
    }
