import uuid
import datetime
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.db.session import get_db
from app.ai.graph import threat_analysis_app
from app.models.threat_report import ThreatAnalysisReport, AnalysisCitation, AnalysisTraceStep
from app.models.auth import User
from app.services.auth_service import AuthService
from app.api.deps import require_permission, verify_csrf
from app.data.mock_security_scenarios import get_scenario_by_id
from app.core.telemetry import (
    observe,
    propagate_attributes,
    CallbackHandler,
    log_threat_score,
    log_monitoring_metrics,
    get_current_trace_id,
    mask_sensitive_data,
    flush_telemetry,
)

logger = logging.getLogger(__name__) if False else None
settings = get_settings()

router = APIRouter(prefix="/api/threats", tags=["Threat Modeling & GenAI Analysis"])

# Curated sample threat intelligence inputs for Screen 6 (Step 1)
SAMPLES = [
    {
        "id": "sample-01",
        "title": "Adversaries abused T1078.004 Cloud Token to Bypass MFA and Dump LSASS",
        "source": "CISA Advisory AA26-001A",
        "text": (
            "A security analyst observed suspicious PowerShell execution originating from an Azure VM jump-box. "
            "Adversaries obtained valid cloud credentials (T1078.004) and abused session tokens to bypass multi-factor authentication. "
            "Following initial access, the actor performed memory injection on LSASS process (T1003.001) on DC-PRIMARY-01 "
            "to extract plaintext Kerberos credentials and attempt Active Directory DCSync directory replication (T1003.006)."
        ),
        "related_ttps": ["T1078.004", "T1003.001", "T1003.006"],
    },
    {
        "id": "sample-02",
        "title": "Emergency Advisory: APT29 Cloud Token & Privilege Escalation Campaign",
        "source": "Microsoft Threat Intelligence",
        "text": (
            "Threat actor APT29 targeted hybrid enterprise environments by abusing OAuth multi-tenant application permissions. "
            "The adversary manipulated app credentials (T1098.005) to grant privileged Exchange.ManageAsApp roles. "
            "Subsequent lateral movement was observed via Pass-the-PRT (T1550) against joined corporate workstations."
        ),
        "related_ttps": ["T1098.005", "T1550", "T1078"],
    },
    {
        "id": "sample-03",
        "title": "Scattered Spider Okta Helpdesk Vishing & MFA Reset Campaign",
        "source": "Okta Security Incident Brief",
        "text": (
            "Social engineering actors conducted voice phishing (vishing) campaigns against the corporate IT help desk. "
            "The callers impersonated high-privilege executives, prompting support agents to reset multi-factor authentication (T1556) "
            "and register adversary-controlled FIDO authenticators. Once inside the identity provider tenant, the actor forged user session cookies (T1539)."
        ),
        "related_ttps": ["T1556", "T1539", "T1078"],
    },
    {
        "id": "sample-04",
        "title": "AD CS ESC1 Vulnerable Certificate Template Abuse for Domain Admin Persistence",
        "source": "SpecterOps BloodHound Telemetry",
        "text": (
            "During an internal identity posture review, an adversary utilized standard user credentials to enroll in a misconfigured "
            "Active Directory Certificate Services (AD CS) template ESC1. The template permitted ENROLLEE_SUPPLIES_SUBJECT, "
            "allowing the attacker to request an authentication certificate specifying the SAN of the Domain Administrator account, "
            "achieving full domain takeover without triggering password change alarms."
        ),
        "related_ttps": ["T1649", "T1078.002", "T1098"],
    }
]


class ThreatAnalysisRequest(BaseModel):
    advisory_text: str = Field(..., min_length=10, description="Submitted security advisory, narrative, or log excerpt")
    sample_id: Optional[str] = Field(default=None, description="Optional ID of loaded sample")
    client_restriction: str = Field(default="ALL", description="ALL, Client Restricted, Unrestricted")
    itdr_scope: str = Field(default="ITDR Scope Only", description="ALL, ITDR Scope Only, Non-ITDR")
    view_mode: str = Field(default="ClientReq", description="ClientReq, MVP1, MVP2, MVP3")
    include_d3fend: bool = Field(default=True, description="Whether to retrieve and map MITRE D3FEND countermeasures")
    max_technique_candidates: int = Field(default=8, ge=1, le=25, description="Max candidate techniques to evaluate")
    selected_scenario_id: Optional[str] = Field(default=None, description="Optional ID of mock security scenario")


@router.get("/samples")
def get_sample_threat_inputs(
    current_user: User = Depends(require_permission("threats:read")),
):
    """Returns curated threat advisory inputs for the Threat Modeling Workspace."""
    return SAMPLES


@router.post("/analyze")
@observe(name="itdr_rag_query")
def analyze_threat(
    req: ThreatAnalysisRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("threats:analyze")),
    _csrf: None = Depends(verify_csrf),
):
    # 0. Emergency killswitch: disable public LLM analysis when activated
    if not settings.PUBLIC_LLM_ANALYSIS_ENABLED and not current_user.has_role("Admin"):
        raise HTTPException(
            status_code=503,
            detail="Public threat analysis execution is temporarily disabled for scheduled maintenance.",
        )

    # 1. Enforce payload size limit
    if len(req.advisory_text) > settings.MAX_ADVISORY_CHARS:
        raise HTTPException(
            status_code=400,
            detail=f"Advisory text exceeds maximum allowed limit of {settings.MAX_ADVISORY_CHARS} characters (received {len(req.advisory_text)}).",
        )

    # 2. Enforce global daily analysis limit for non-admins
    if not current_user.has_role("Admin"):
        cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=24)
        global_count = db.query(ThreatAnalysisReport).filter(
            ThreatAnalysisReport.created_at >= cutoff,
        ).count()
        if global_count >= settings.GLOBAL_DAILY_ANALYSIS_LIMIT:
            raise HTTPException(
                status_code=429,
                detail=f"Global daily threat analysis capacity reached ({settings.GLOBAL_DAILY_ANALYSIS_LIMIT} analyses/day). Please try again tomorrow.",
                headers={"Retry-After": "86400"},
            )

    # 3. Enforce per-user daily threat analysis quota for non-admins (Demo Analysts)
    if not current_user.has_role("Admin"):
        cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=24)
        recent_count = db.query(ThreatAnalysisReport).filter(
            ThreatAnalysisReport.created_by_user_id == current_user.id,
            ThreatAnalysisReport.created_at >= cutoff,
        ).count()

        if recent_count >= settings.DAILY_ANALYSIS_LIMIT:
            auth_svc = AuthService(db)
            auth_svc.log_audit_event(
                user_id=current_user.id,
                action="analysis_quota_exceeded",
                resource="threat_analysis",
                metadata={"limit": settings.DAILY_ANALYSIS_LIMIT, "recent_count": recent_count},
            )
            raise HTTPException(
                status_code=429,
                detail=f"Daily threat analysis quota exceeded ({settings.DAILY_ANALYSIS_LIMIT} analyses per 24 hours). Please try again tomorrow.",
                headers={"Retry-After": "86400"},
            )

    report_id = f"REP-{datetime.datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"

    # Atomic quota reservation: pre-insert processing record so concurrent requests cannot race
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    pre_report = ThreatAnalysisReport(
        report_id=report_id,
        input_advisory=req.advisory_text,
        report_title="Threat Analysis in Progress...",
        executive_summary="Report is being generated by LangGraph multi-agent analysis workflow.",
        severity="Medium",
        structured_report={},
        completion_status="Processing",
        is_demo=False,
        created_by_user_id=current_user.id,
        created_at=now_utc,
    )
    db.add(pre_report)
    db.commit()

    initial_state = {
        "report_id": report_id,
        "advisory_text": req.advisory_text,
        "sample_id": req.sample_id,
        "client_restriction": req.client_restriction,
        "itdr_scope": req.itdr_scope,
        "view_mode": req.view_mode,
        "include_d3fend": req.include_d3fend,
        "max_technique_candidates": req.max_technique_candidates,
        "created_by_user_id": current_user.id,
        "extracted_indicators": {},
        "retrieval_query": "",
        "candidate_techniques": [],
        "d3fend_countermeasures": [],
        "coverage_records": [],
        "highest_retrieval_confidence": 0.0,
        "highest_vector_similarity": 0.0,
        "highest_rerank_score": None,
        "rerank_applied": False,
        "insufficient_evidence": False,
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
        # Security Guardrail fields
        "input_security_status": "CLEAN",
        "input_security_risk": 0.0,
        "input_security_findings": [],
        "retrieved_context_security_status": "CLEAN",
        "retrieved_context_findings": [],
        "suspicious_document_ids": [],
        "quarantined_document_ids": [],
        "raw_retrieved_candidates": [],
        "raw_retrieved_d3fend": [],
        "trusted_candidate_techniques": [],
        "trusted_d3fend_countermeasures": [],
        "output_security_status": "CLEAN",
        "output_security_findings": [],
        "review_reasons": [],
        "guardrail_metadata": {},
        "validation_status": "PENDING",
        "is_schema_repaired": False,
        "is_fallback_generation": False,
        # Agentic Investigation Telemetry & State (Phase 1)
        "investigation_plan": None,
        "investigation_queries": [],
        "investigation_iteration": 0,
        "max_investigation_iterations": 2,
        "evidence_gaps": [],
        "evidence_assessment": None,
        "investigation_history": [],
        "investigation_decision": None,
        "investigation_status": "NOT_STARTED",
        # Mock Security Telemetry (Phase 2)
        "selected_scenario_id": req.selected_scenario_id,
        "mock_edr_events": list(get_scenario_by_id(req.selected_scenario_id).get("edr_events", [])) if (req.selected_scenario_id and get_scenario_by_id(req.selected_scenario_id)) else [],
        "mock_siem_alerts": list(get_scenario_by_id(req.selected_scenario_id).get("siem_alerts", [])) if (req.selected_scenario_id and get_scenario_by_id(req.selected_scenario_id)) else [],
        "trusted_edr_events": [],
        "trusted_siem_alerts": [],
        "normalized_evidence": [],
    }

    # Extract request session and user identity for Langfuse tracing
    session_id = request.cookies.get(settings.SESSION_COOKIE_NAME) or req.sample_id or report_id
    user_id = str(current_user.id)
    trace_tags = ["itdr", "threat_detection", "rag"]
    trace_metadata = {
        "user_email": current_user.email,
        "user_role": current_user.role_names[0] if current_user.role_names else "Demo Analyst",
        "itdr_scope": req.itdr_scope,
        "view_mode": req.view_mode,
        "client_restriction": req.client_restriction,
        "sample_id": req.sample_id,
        "report_id": report_id,
    }

    try:
        with propagate_attributes(
            user_id=user_id,
            session_id=session_id,
            tags=trace_tags,
            metadata=trace_metadata,
        ):
            langfuse_cb = CallbackHandler()
            result = threat_analysis_app.invoke(
                initial_state,
                config={"callbacks": [langfuse_cb]},
            )
    except Exception as e:
        db.query(ThreatAnalysisReport).filter_by(report_id=report_id).update({
            "completion_status": "Failed",
            "executive_summary": f"Analysis failed: {str(e)}",
        })
        db.commit()
        flush_telemetry()
        raise HTTPException(status_code=500, detail=f"Threat analysis execution failed: {str(e)}")

    # Severity & Threat Score Logging (Requirement 3.E)
    structured_report = result.get("structured_report") or {}
    severity = structured_report.get("severity", "High")
    severity_rationale = structured_report.get("severity_rationale", "")
    retrieval_conf = float(result.get("highest_retrieval_confidence", 0.0) or 0.0)

    # Compute numeric confidence metric
    severity_weight_map = {"Critical": 0.95, "High": 0.85, "Medium": 0.65, "Low": 0.40}
    confidence_value = retrieval_conf if retrieval_conf > 0 else severity_weight_map.get(severity, 0.75)

    trace_id = get_current_trace_id()
    if trace_id:
        log_threat_score(
            trace_id=trace_id,
            name="threat_confidence",
            value=round(confidence_value, 2),
            comment=f"Automated ITDR severity assessment: {severity} - {severity_rationale[:200]}",
        )
        log_threat_score(
            trace_id=trace_id,
            name="threat_severity",
            value=severity,
            comment=f"Assigned threat severity level: {severity}",
        )
        # Layer 3 Live Production Monitoring: Deterministic checks (no LLM calls)
        unsupported_att = result.get("unsupported_attack_ids", [])
        unsupported_d3f = result.get("unsupported_d3fend_ids", [])
        invalid_cits = result.get("invalid_citations_count", 0)
        is_insufficient = result.get("status") == "INSUFFICIENT_EVIDENCE" or result.get("insufficient_evidence", False)
        highest_vec = float(result.get("highest_vector_similarity", 0.0) or 0.0)
        highest_rerank = result.get("highest_rerank_score")

        log_monitoring_metrics(
            trace_id=trace_id,
            metrics={
                "unsupported_attack_ids_count": len(unsupported_att),
                "unsupported_d3fend_ids_count": len(unsupported_d3f),
                "invalid_citations_count": invalid_cits,
                "highest_vector_similarity": highest_vec,
                "highest_rerank_score": highest_rerank,
                "rerank_applied": bool(result.get("rerank_applied", False)),
                "insufficient_evidence": is_insufficient,
                "has_explicit_attack_id": bool(result.get("extracted_indicators", {}).get("attack_ids")),
                "is_fallback_generation": bool(result.get("is_fallback_generation", False)),
            },
        )

    # Immediately flush telemetry to avoid event loss in background workers
    flush_telemetry()

    return {
        "report_id": result.get("report_id", report_id),
        "status": result.get("status", "COMPLETED"),
        "report": result.get("structured_report"),
        "citations": result.get("citations", []),
        "trace_steps": result.get("trace_steps", []),
        "execution_duration_ms": sum(s.get("duration_ms", 0.0) for s in result.get("trace_steps", [])),
        "highest_vector_similarity": float(result.get("highest_vector_similarity", 0.0) or 0.0),
        "highest_rerank_score": result.get("highest_rerank_score"),
        "rerank_applied": bool(result.get("rerank_applied", False)),
        "unsupported_attack_ids": result.get("unsupported_attack_ids", []),
        "unsupported_d3fend_ids": result.get("unsupported_d3fend_ids", []),
        "invalid_citations_count": int(result.get("invalid_citations_count", 0) or 0),
        # Agentic Investigation Telemetry (Phase 1)
        "evidence_assessment": result.get("evidence_assessment"),
        "evidence_gaps": result.get("evidence_gaps", []),
        "investigation_plan": result.get("investigation_plan"),
        "investigation_queries": result.get("investigation_queries", []),
        "investigation_history": result.get("investigation_history", []),
        "investigation_decision": result.get("investigation_decision"),
        "investigation_iteration": result.get("investigation_iteration", 0),
        # Mock Security Telemetry (Phase 2)
        "selected_scenario_id": result.get("selected_scenario_id"),
        "mock_edr_events": result.get("trusted_edr_events", result.get("mock_edr_events", [])),
        "mock_siem_alerts": result.get("trusted_siem_alerts", result.get("mock_siem_alerts", [])),
        "normalized_evidence": result.get("normalized_evidence", []),
    }


@router.get("/reports")
def list_reports(
    status: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("threats:read")),
):
    """Lists completed threat intelligence reports with pagination and filtering."""
    query = db.query(ThreatAnalysisReport)

    # Multi-tenant isolation: non-admins only see their own reports plus shared demo reports
    if not current_user.has_role("Admin"):
        query = query.filter(
            (ThreatAnalysisReport.created_by_user_id == current_user.id) |
            (ThreatAnalysisReport.created_by_user_id.is_(None)) |
            (ThreatAnalysisReport.is_demo.is_(True))
        )

    if status and status != "ALL":
        query = query.filter(ThreatAnalysisReport.completion_status == status)
    if search:
        query = query.filter(
            (ThreatAnalysisReport.report_title.ilike(f"%{search}%")) |
            (ThreatAnalysisReport.report_id.ilike(f"%{search}%"))
        )

    total = query.count()
    records = query.order_by(ThreatAnalysisReport.created_at.desc()).offset(offset).limit(limit).all()

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "reports": [
            {
                "id": r.id,
                "report_id": r.report_id,
                "title": r.report_title,
                "summary": r.executive_summary,
                "severity": r.severity,
                "status": r.completion_status,
                "model_provider": r.model_provider,
                "model_name": r.model_name,
                "duration_ms": r.execution_duration_ms,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in records
        ]
    }


@router.get("/reports/{report_id}")
def get_report_detail(
    report_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("threats:read")),
):
    """Retrieves full report brief with evidence citations and execution trace steps."""
    rep = db.query(ThreatAnalysisReport).filter(
        (ThreatAnalysisReport.report_id == report_id) |
        (ThreatAnalysisReport.id == int(report_id) if report_id.isdigit() else False)
    ).first()

    if not rep:
        raise HTTPException(status_code=404, detail=f"Report {report_id} not found")

    # Multi-tenant isolation: non-admins can only view their own reports or public demo reports
    if not current_user.has_role("Admin"):
        is_owner = (rep.created_by_user_id == current_user.id)
        is_demo_rep = (rep.created_by_user_id is None or rep.is_demo)
        if not is_owner and not is_demo_rep:
            raise HTTPException(status_code=404, detail=f"Report {report_id} not found")

    return {
        "report_id": rep.report_id,
        "title": rep.report_title,
        "severity": rep.severity,
        "severity_rationale": rep.severity_rationale,
        "executive_summary": rep.executive_summary,
        "input_advisory": rep.input_advisory,
        "status": rep.completion_status,
        "model_provider": rep.model_provider,
        "model_name": rep.model_name,
        "duration_ms": rep.execution_duration_ms,
        "created_at": rep.created_at.isoformat() if rep.created_at else None,
        "structured_report": rep.structured_report,
        "citations": [
            {
                "source_id": c.cited_source_id,
                "external_id": c.external_id,
                "source_url": c.source_url,
                "excerpt": c.excerpt,
                "relevance_score": c.relevance_score,
                "citation_role": c.citation_role,
            }
            for c in rep.citations
        ],
        "trace_steps": [
            {
                "step_name": s.step_name,
                "status": s.status,
                "duration_ms": s.duration_ms,
                "metadata": s.trace_metadata,
                "error": s.error_details,
            }
            for s in rep.trace_steps
        ],
    }
