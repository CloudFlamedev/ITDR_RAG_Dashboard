import time
import datetime
import logging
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
from app.models.coverage import DetectionRuleTechnique, DetectionRule
from app.db.session import SessionLocal
from app.core.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()

# Regex to detect suspicious command execution, SQL injection, or external script attempts in queries
DISALLOWED_QUERY_PATTERNS = [
    re.compile(r"\b(exec|execute|system|popen|subprocess)\b", re.IGNORECASE),
    re.compile(r"\b(select\s+.+\s+from|drop\s+table|union\s+select|insert\s+into)\b", re.IGNORECASE),
    re.compile(r"\b(https?://[^\s]+)\b", re.IGNORECASE),
    re.compile(r"\b(rm\s+-rf|curl\s+|wget\s+|chmod\s+|bash\s+-c|sh\s+-c|nc\s+-e)\b", re.IGNORECASE),
    re.compile(r"[;|<>&`$]", re.IGNORECASE),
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
    for cand in candidate_techniques:
        tid = cand.get("technique_id", "Unknown")
        name = cand.get("name", "Unnamed")
        tactics = cand.get("tactics", [])
        score = cand.get("similarity_score", cand.get("vector_score", 0.0))
        tactic_str = f" ({', '.join(tactics)})" if tactics else ""
        supported_findings.append(
            f"Technique {tid} - {name}{tactic_str} supported with confidence {score:.2f}."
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
    for cand in candidate_techniques:
        for tac in cand.get("tactics", []):
            covered_tactics.add(tac.lower().replace(" ", "_"))

    for tactic_category, keywords in TACTIC_INDICATORS.items():
        # Check if advisory mentions this tactic or its indicators
        is_mentioned = any(kw in text_lower for kw in keywords)
        if is_mentioned:
            # Check if any candidate technique covers this category
            # A candidate covers it if its tactic matches or its name/description contains related keywords
            is_covered = any(
                tactic_category in tac or tac in tactic_category
                for tac in covered_tactics
            )
            if not is_covered:
                # Also check candidate names/descriptions
                is_covered = any(
                    any(kw in (c.get("name", "") + " " + c.get("description", "")).lower() for kw in keywords[:3])
                    for c in candidate_techniques
                )

            if not is_covered:
                evidence_gaps.append(
                    EvidenceGapSchema(
                        gap=f"{tactic_category.replace('_', ' ').title()} evidence missing",
                        category=tactic_category,
                        reason=f"The advisory narrative describes {tactic_category.replace('_', ' ')} activity, but no retrieved candidate covers this tactic."
                    )
                )

    # 4. Check D3FEND countermeasure coverage when enabled
    if include_d3fend and candidate_techniques:
        if not d3fend_countermeasures:
            evidence_gaps.append(
                EvidenceGapSchema(
                    gap="D3FEND defensive countermeasures missing",
                    category="countermeasures",
                    reason="Identified ATT&CK techniques lack mapped defensive countermeasure recommendations."
                )
            )

    # 5. Check conflicting evidence
    is_cloud_only = ("azure" in text_lower or "okta" in text_lower or "aws" in text_lower) and not any(k in text_lower for k in ["domain controller", "active directory", "dc-", "on-prem", "hybrid"])
    has_onprem_only = any("active directory" in (c.get("name", "") + " " + c.get("description", "")).lower() for c in candidate_techniques) and not any("cloud" in (c.get("name", "") + " " + c.get("description", "")).lower() for c in candidate_techniques)
    if is_cloud_only and has_onprem_only and len(candidate_techniques) > 3:
        conflicting_evidence.append(
            "Advisory describes cloud-only identity scope, but retrieved candidates focus primarily on on-premises Active Directory."
        )

    # Check architecture/OS mismatch conflict (e.g. on-prem Active Directory DC vs purely mobile Android/iOS techniques)
    has_dc_ad = any(k in text_lower for k in ["domain controller", "active directory", "dc-", "kerberos", "dcsync"])
    mobile_only = bool(candidate_techniques) and all(
        any(m in (c.get("name", "") + " " + c.get("description", "")).lower() for m in ["android", "ios", "mobile", "gps", "location tracking"])
        for c in candidate_techniques
    )
    if has_dc_ad and mobile_only:
        conflicting_evidence.append(
            "Advisory describes Windows Active Directory domain compromise, but retrieved candidates are mobile/device-only techniques."
        )

    # 6. Determine overall evidence status
    # Check if query is completely benign / operational (e.g. printer paper jam, network ping)
    has_security_keywords = any(kw in text_lower for kw in ["attack", "compromise", "malware", "adversary", "threat", "credentials", "token", "injection", "privilege", "bypass", "exploit", "cisa", "apt", "breach"])
    is_benign_operational = not has_security_keywords and len(explicit_attack_ids) == 0 and len(candidate_techniques) == 0

    if is_benign_operational or (insufficient_evidence_initial and len(candidate_techniques) == 0 and not has_security_keywords) or (len(candidate_techniques) == 0 and not has_security_keywords and not explicit_attack_ids):
        evidence_status = "INSUFFICIENT"
        assessment_reason = "Submitted advisory does not contain recognized identity threat telemetry or MITRE technique indicators."
        evidence_gaps = []  # No gaps to investigate for non-security queries
    elif conflicting_evidence:
        evidence_status = "CONFLICTING"
        assessment_reason = f"Detected {len(conflicting_evidence)} conflicting assertions requiring human security review."
    elif not candidate_techniques:
        evidence_status = "INSUFFICIENT"
        assessment_reason = "No candidate techniques have been retrieved above confidence threshold."
    elif evidence_gaps:
        evidence_status = "PARTIAL"
        assessment_reason = f"Current context partially supports observed threat activity; {len(evidence_gaps)} evidence gaps identified."
    else:
        evidence_status = "SUFFICIENT"
        assessment_reason = "Retrieved ATT&CK and D3FEND context provides comprehensive, grounded coverage for the advisory."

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
    # Use trusted candidates if screened, otherwise candidates
    candidates = state.get("trusted_candidate_techniques", state.get("candidate_techniques", []))
    d3fend = state.get("trusted_d3fend_countermeasures", state.get("d3fend_countermeasures", []))
    coverage = state.get("coverage_records", [])
    include_d3fend = state.get("include_d3fend", True)
    insufficient_evidence_initial = state.get("insufficient_evidence", False)

    assessment = _assess_evidence_coverage_deterministic(
        advisory_text=advisory_text,
        extracted_indicators=extracted_indicators,
        candidate_techniques=candidates,
        d3fend_countermeasures=d3fend,
        coverage_records=coverage,
        include_d3fend=include_d3fend,
        insufficient_evidence_initial=insufficient_evidence_initial,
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

    if evidence_status == "CONFLICTING":
        decision = "NEEDS_HUMAN_REVIEW"
        reason = "Significant conflicting evidence detected across retrieved knowledge sources."
    elif evidence_status == "INSUFFICIENT" and not candidates:
        # Non-security query or empty results
        decision = "STOP"
        reason = "No candidate techniques found; narrative does not match MITRE ITDR threat knowledge."
    elif evidence_status == "SUFFICIENT":
        decision = "GENERATE_REPORT"
        reason = "Evidence is sufficient to synthesize a grounded threat analysis report."
    elif evidence_status == "PARTIAL":
        if iteration < max_iterations and evidence_gaps:
            decision = "CONTINUE"
            reason = f"Evidence gaps remain ({len(evidence_gaps)} identified); proceeding to investigation cycle {iteration + 1} of {max_iterations}."
        elif iteration >= max_iterations:
            decision = "GENERATE_REPORT" if candidates else "STOP"
            reason = f"Maximum investigation iterations ({max_iterations}) reached. " + (
                "Proceeding to report generation with available partial evidence and uncertainty notes."
                if candidates else "Halting investigation as insufficient evidence remains."
            )
        else:
            decision = "GENERATE_REPORT" if candidates else "STOP"
            reason = "No further targeted queries can be generated from remaining gaps."
    else:
        # Catch-all
        if iteration >= max_iterations:
            decision = "GENERATE_REPORT" if candidates else "STOP"
            reason = f"Reached iteration limit ({max_iterations})."
        elif evidence_gaps:
            decision = "CONTINUE"
            reason = f"Attempting follow-up investigation for {len(evidence_gaps)} gaps."
        else:
            decision = "GENERATE_REPORT" if candidates else "STOP"
            reason = "Finalizing decision."

    decision_model = InvestigationDecisionSchema(
        decision=decision,
        reason=reason,
        iteration=iteration,
        max_iterations=max_iterations,
        confidence_score=state.get("highest_retrieval_confidence", 0.0),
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
    advisory_text = state.get("advisory_text", "")
    extracted_indicators = state.get("extracted_indicators", {})
    history = state.get("investigation_history", [])
    iteration = state.get("investigation_iteration", 0) + 1

    # Extract previously executed queries to avoid repeating searches
    executed_queries: Set[str] = set()
    for h in history:
        for q in h.get("queries_executed", []):
            executed_queries.add(q.lower().strip())

    planned_queries: List[InvestigationQuerySchema] = []

    # Map indicators for context enrichment
    accounts = extracted_indicators.get("accounts", [])
    hosts = extracted_indicators.get("hosts", [])
    target_env = "Active Directory" if any("dc-" in h.lower() for h in hosts) else "identity systems"

    for gap in evidence_gaps:
        category = gap.get("category", "")
        gap_desc = gap.get("gap", "")

        if category == "countermeasures":
            # Formulate D3FEND query
            cand_names = [c.get("name", "") for c in state.get("candidate_techniques", [])[:3]]
            cand_str = " ".join(cand_names) if cand_names else "identity threat defense"
            q_text = f"MITRE D3FEND countermeasures for {cand_str}"[:120].strip()
            if q_text.lower() not in executed_queries:
                planned_queries.append(
                    InvestigationQuerySchema(
                        query=q_text,
                        target="D3FEND",
                        reason=f"Address countermeasure gap: {gap_desc}",
                    )
                )
                executed_queries.add(q_text.lower())
        elif category == "explicit_technique":
            # Search specific explicit technique
            m = re.search(r"\b(T\d{4}(?:\.\d{3})?)\b", gap_desc)
            if m:
                tid = m.group(1)
                q_text = f"MITRE ATT&CK technique {tid} procedures and detection"
                if q_text.lower() not in executed_queries:
                    planned_queries.append(
                        InvestigationQuerySchema(
                            query=q_text,
                            target="ATTACK",
                            reason=f"Retrieve explicit indicator context for {tid}",
                        )
                    )
                    executed_queries.add(q_text.lower())
        else:
            # Formulate targeted ATT&CK query for tactic gap
            tactic_name = category.replace("_", " ")
            q_text = f"{target_env} {tactic_name} techniques in identity environments"[:120].strip()
            if q_text.lower() not in executed_queries:
                planned_queries.append(
                    InvestigationQuerySchema(
                        query=q_text,
                        target="ATTACK",
                        reason=f"Targeted search for missing {tactic_name} evidence",
                    )
                )
                executed_queries.add(q_text.lower())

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
        validated=True,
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
    Validates query structure, allowed targets (ATTACK / D3FEND), maximum count (<=5),
    query length, deduplication, and safety screening against malicious command injection.
    """
    start = time.perf_counter()

    plan = state.get("investigation_plan") or {}
    raw_queries = plan.get("investigation_queries") or state.get("investigation_queries") or []

    validated_queries: List[Dict[str, Any]] = []
    rejected_queries: List[Dict[str, Any]] = []
    seen_in_plan: Set[str] = set()

    for item in raw_queries:
        if not isinstance(item, dict):
            rejected_queries.append({"item": str(item), "reason": "Query must be a dictionary"})
            continue

        query_str = (item.get("query") or "").strip()
        target = (item.get("target") or "").strip().upper()
        reason = (item.get("reason") or "Investigation follow-up").strip()

        # 1. Allowed targets validation
        if target not in ["ATTACK", "D3FEND"]:
            rejected_queries.append({
                "query": query_str,
                "target": target,
                "reason": f"Disallowed target '{target}'. Allowed targets are strictly ATTACK or D3FEND."
            })
            continue

        # 2. Length limits validation
        if len(query_str) < 3 or len(query_str) > 300:
            rejected_queries.append({
                "query": query_str,
                "target": target,
                "reason": f"Query length {len(query_str)} out of bounds (3-300 characters)."
            })
            continue

        # 3. Security & Injection validation
        has_disallowed = any(pat.search(query_str) for pat in DISALLOWED_QUERY_PATTERNS)
        if has_disallowed:
            rejected_queries.append({
                "query": query_str,
                "target": target,
                "reason": "Query contained disallowed execution, SQL, URL, or shell syntax."
            })
            continue

        # 4. Deduplication
        norm_key = f"{target}:{query_str.lower()}"
        if norm_key in seen_in_plan:
            rejected_queries.append({
                "query": query_str,
                "target": target,
                "reason": "Duplicate query within the same plan."
            })
            continue
        seen_in_plan.add(norm_key)

        if len(validated_queries) >= 5:
            rejected_queries.append({
                "query": query_str,
                "target": target,
                "reason": "Exceeded maximum 5 queries limit per investigation cycle.",
            })
            continue

        validated_queries.append({
            "query": query_str,
            "target": target,
            "reason": reason,
        })

    # Update plan with sanitized validated queries
    updated_plan = dict(plan)
    updated_plan["investigation_queries"] = validated_queries
    updated_plan["validated"] = True
    updated_plan["is_valid"] = len(validated_queries) > 0
    updated_plan["rejected_count"] = len(rejected_queries)
    updated_plan["validated_count"] = len(validated_queries)

    trace_step = {
        "step_name": "validate_investigation_plan",
        "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "status": "SUCCESS",
        "duration_ms": round((time.perf_counter() - start) * 1000, 2),
        "metadata": {
            "validated_queries_count": len(validated_queries),
            "rejected_queries_count": len(rejected_queries),
            "rejections": rejected_queries,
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
    current_iteration = state.get("investigation_iteration", 0) + 1

    existing_attack_ids = {c["technique_id"]: idx for idx, c in enumerate(current_candidates)}
    existing_d3fend_ids = {d["d3fend_id"] for d in current_d3fend}

    new_attack_added = 0
    new_d3fend_added = 0
    executed_query_strings: List[str] = []

    db: Session = SessionLocal()
    try:
        retriever = RetrievalService(db)

        for q in queries:
            q_text = q.get("query", "")
            target = q.get("target", "ATTACK")
            executed_query_strings.append(q_text)

            if target == "ATTACK":
                ret_res = retriever.retrieve(
                    advisory_text=q_text,
                    max_candidates=4,
                    include_d3fend=False,
                )
                for cand in ret_res.get("candidates", []):
                    tid = cand["technique_id"]
                    if tid in existing_attack_ids:
                        # Merge evidence snippets and take highest vector score
                        idx = existing_attack_ids[tid]
                        existing = current_candidates[idx]
                        existing["similarity_score"] = max(existing.get("similarity_score", 0.0), cand.get("similarity_score", 0.0))
                        existing["vector_score"] = max(existing.get("vector_score", 0.0), cand.get("vector_score", 0.0))
                        # Merge new evidence snippets
                        seen_sources = {snip.get("source_id") for snip in existing.get("evidence_snippets", [])}
                        for snip in cand.get("evidence_snippets", []):
                            if snip.get("source_id") not in seen_sources and len(existing.get("evidence_snippets", [])) < 4:
                                existing.setdefault("evidence_snippets", []).append(snip)
                                seen_sources.add(snip.get("source_id"))
                    else:
                        # Append new candidate technique
                        cand_copy = dict(cand)
                        cand_copy["investigation_iteration"] = current_iteration
                        current_candidates.append(cand_copy)
                        existing_attack_ids[tid] = len(current_candidates) - 1
                        new_attack_added += 1

            elif target == "D3FEND":
                cand_ids = list(existing_attack_ids.keys())
                d3f_res = retriever._retrieve_d3fend_countermeasures(
                    query_text=q_text,
                    candidate_technique_ids=cand_ids,
                    explicit_d3fend_ids=[],
                )
                for d3f in d3f_res:
                    did = d3f["d3fend_id"]
                    if did not in existing_d3fend_ids:
                        current_d3fend.append(d3f)
                        existing_d3fend_ids.add(did)
                        new_d3fend_added += 1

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
            tid = cand["technique_id"]
            direct_maps = mappings_by_tid.get(tid, [])
            parent_maps = mappings_by_tid.get(tid.split(".")[0], []) if "." in tid else []
            combined_mappings = direct_maps + [m for m in parent_maps if m not in direct_maps]

            tools = sorted(list(set(m.rule.tool for m in combined_mappings)))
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

    history_item = InvestigationHistoryItemSchema(
        iteration=current_iteration,
        decision=state.get("investigation_decision", "CONTINUE"),
        queries_executed=executed_query_strings,
        new_attack_candidates_count=new_attack_added,
        new_d3fend_count=new_d3fend_added,
        evidence_status_before=state.get("evidence_assessment", {}).get("evidence_status", "UNKNOWN"),
        evidence_status_after="IN_PROGRESS",
        duration_ms=duration,
    )

    updated_history = list(state.get("investigation_history", [])) + [history_item.model_dump()]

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
            "total_candidates": len(current_candidates),
            "total_d3fend": len(current_d3fend),
        },
        "error": None,
    }

    return {
        "candidate_techniques": current_candidates,
        "d3fend_countermeasures": current_d3fend,
        "coverage_records": coverage_assessments,
        "investigation_iteration": current_iteration,
        "investigation_history": updated_history,
        "trace_steps": state.get("trace_steps", []) + [trace_step],
    }
