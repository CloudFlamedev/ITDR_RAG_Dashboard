import logging
from langgraph.graph import StateGraph, END
from app.ai.state import ThreatAnalysisState
from app.core.config import get_settings
from app.ai.nodes.input_nodes import (
    validate_input,
    extract_entities_and_indicators,
    build_retrieval_query,
)
from app.ai.nodes.retrieval_nodes import (
    retrieve_attack_context,
    retrieve_d3fend_context,
    rank_and_deduplicate_candidates,
)
from app.ai.nodes.generation_nodes import (
    build_grounded_prompt,
    generate_structured_report,
    validate_report_and_citations,
    handle_insufficient_evidence_or_model_error,
)
from app.ai.nodes.persistence_nodes import persist_report_and_trace
from app.ai.nodes.guardrail_nodes import (
    screen_input_for_injection,
    screen_retrieved_context,
    validate_output_safety,
    handle_security_review,
)
from app.ai.nodes.investigation_nodes import (
    evaluate_evidence_gaps,
    decide_investigation,
    plan_investigation,
    validate_investigation_plan,
    execute_investigation,
)

logger = logging.getLogger(__name__)
settings = get_settings()


def route_after_input_validation(state: ThreatAnalysisState) -> str:
    """
    Route 1: Preserves existing error gate for empty/invalid inputs.
    Routes valid input to the screen_input_for_injection guardrail node.
    """
    if state.get("status") == "ERROR":
        return "handle_insufficient_evidence_or_model_error"
    return "screen_input_for_injection"


def route_after_input_screening(state: ThreatAnalysisState) -> str:
    """
    Route 2: Guardrail Edge evaluating direct prompt injection and jailbreaks.
    In enforce mode, high-risk adversarial input routes directly to handle_security_review.
    In monitor mode or clean input, proceeds to entity extraction.
    """
    if settings.guardrails_enforce and state.get("input_security_status") in ["BLOCKED", "SUSPICIOUS"]:
        logger.warning(
            f"Advisory {state.get('report_id')} flagged with {state.get('input_security_status')} "
            "by input injection guardrail. Diverting to security review."
        )
        return "handle_security_review"
    return "extract_entities_and_indicators"


def route_after_context_screening(state: ThreatAnalysisState) -> str:
    """
    Route 3: Guardrail Edge evaluating retrieved context for indirect prompt injection.
    In enforce mode, if all evidence was quarantined and insufficient trusted context remains,
    routes to handle_security_review. Otherwise, proceeds to evidence assessment.
    """
    if settings.guardrails_enforce and state.get("retrieved_context_security_status") == "BLOCKED":
        logger.warning(
            f"Advisory {state.get('report_id')} blocked by retrieved context guardrail. "
            "Diverting to security review."
        )
        return "handle_security_review"
    return "evaluate_evidence_gaps"


def route_after_investigation_decision(state: ThreatAnalysisState) -> str:
    """
    Route 4: Bounded Investigation Loop Edge.
    Evaluates investigation decision from the Evidence Assessment and Decision components:
    - If security guardrails enforce mode and context or input is BLOCKED: routes to handle_security_review.
    - CONTINUE: Evidence gaps exist and iteration limit not reached; routes to plan_investigation.
    - GENERATE_REPORT: Evidence is sufficient or iteration limit reached; routes to build_grounded_prompt.
    - NEEDS_HUMAN_REVIEW: Conflicting evidence detected; routes to handle_security_review.
    - STOP: Insufficient evidence and no viable queries; routes to handle_insufficient_evidence_or_model_error.
    """
    if settings.guardrails_enforce and (
        state.get("retrieved_context_security_status") == "BLOCKED"
        or state.get("input_security_status") == "BLOCKED"
    ):
        logger.warning(
            f"Advisory {state.get('report_id')}: Blocked by security guardrails during investigation decision. "
            "Diverting to security review."
        )
        return "handle_security_review"

    decision = state.get("investigation_decision", "STOP")
    if decision == "CONTINUE":
        return "plan_investigation"
    elif decision == "GENERATE_REPORT":
        return "build_grounded_prompt"
    elif decision == "NEEDS_HUMAN_REVIEW":
        return "handle_security_review"
    else:  # STOP
        return "handle_insufficient_evidence_or_model_error"


def route_after_investigation_validation(state: ThreatAnalysisState) -> str:
    """
    Route 4b: Guardrail/Validation Edge after plan validation.
    Enforces that empty or rejected investigation plans cannot enter retrieval execution.
    - If security guardrails enforce mode and plan was rejected for security injection,
      or context/input is BLOCKED: routes to handle_security_review.
    - If valid queries exist, proceeds to execute_investigation.
    - If no valid queries exist:
      - If candidate techniques already exist and context is not blocked, proceeds to build_grounded_prompt.
      - Otherwise, proceeds to handle_insufficient_evidence_or_model_error.
    """
    plan = state.get("investigation_plan") or {}
    if settings.guardrails_enforce and (
        plan.get("security_rejected")
        or state.get("retrieved_context_security_status") == "BLOCKED"
        or state.get("input_security_status") == "BLOCKED"
    ):
        logger.warning(
            f"Advisory {state.get('report_id')}: Plan validation or context blocked by security guardrails. "
            "Diverting to security review."
        )
        return "handle_security_review"

    queries = state.get("investigation_queries") or plan.get("investigation_queries") or []
    if queries:
        return "execute_investigation"

    candidates = state.get("candidate_techniques", [])
    if candidates and state.get("retrieved_context_security_status") != "BLOCKED":
        logger.info(
            f"Advisory {state.get('report_id')}: Plan validation produced 0 valid queries. "
            "Proceeding to report generation with existing candidate evidence."
        )
        return "build_grounded_prompt"
    else:
        logger.info(
            f"Advisory {state.get('report_id')}: Plan validation produced 0 valid queries and no valid candidates exist. "
            "Proceeding to insufficient evidence brief."
        )
        return "handle_insufficient_evidence_or_model_error"



def route_after_output_safety(state: ThreatAnalysisState) -> str:
    """
    Route 5: Guardrail Edge validating generated report safety, prompt leakage, and false claims.
    In enforce mode, reports with critical safety violations (UNSAFE) or unsupported claims (UNGROUNDED)
    divert to handle_security_review.
    Non-malicious fallback or schema-repaired reports proceed to persistence with PARTIAL status.
    """
    if settings.guardrails_enforce:
        out_status = state.get("output_security_status")
        if out_status in ["UNSAFE", "UNGROUNDED", "FLAGGED"]:
            logger.warning(
                f"Advisory {state.get('report_id')} generated non-verified or unsafe output ({out_status}). "
                "Diverting to security review."
            )
            return "handle_security_review"
    return "persist_report_and_trace"


def create_threat_analysis_graph():
    """
    Compiles the 20-node stateful LangGraph workflow for Agentic ITDR Threat Modeling:
    - Multi-layer AI security guardrails (direct injection, indirect injection, output safety)
    - Evidence Assessment Agent (gap identification, coverage & conflict analysis)
    - Investigation Planning Agent (bounded targeted query formulation)
    - Investigation Plan Validation (security, length, target constraints)
    - Bounded iterative retrieval loop (max 2 cycles over ATT&CK & D3FEND)
    - Explainable report synthesis, citation verification, and persistence.
    """
    workflow = StateGraph(ThreatAnalysisState)

    # 1. Register All 20 Nodes
    workflow.add_node("validate_input", validate_input)
    workflow.add_node("screen_input_for_injection", screen_input_for_injection)
    workflow.add_node("extract_entities_and_indicators", extract_entities_and_indicators)
    workflow.add_node("build_retrieval_query", build_retrieval_query)
    workflow.add_node("retrieve_attack_context", retrieve_attack_context)
    workflow.add_node("retrieve_d3fend_context", retrieve_d3fend_context)
    workflow.add_node("rank_and_deduplicate_candidates", rank_and_deduplicate_candidates)
    workflow.add_node("screen_retrieved_context", screen_retrieved_context)

    # Agentic Investigation Workflow Nodes
    workflow.add_node("evaluate_evidence_gaps", evaluate_evidence_gaps)
    workflow.add_node("decide_investigation", decide_investigation)
    workflow.add_node("plan_investigation", plan_investigation)
    workflow.add_node("validate_investigation_plan", validate_investigation_plan)
    workflow.add_node("execute_investigation", execute_investigation)

    # Report Synthesis, Safety & Persistence Nodes
    workflow.add_node("build_grounded_prompt", build_grounded_prompt)
    workflow.add_node("generate_structured_report", generate_structured_report)
    workflow.add_node("validate_report_and_citations", validate_report_and_citations)
    workflow.add_node("validate_output_safety", validate_output_safety)
    workflow.add_node("handle_security_review", handle_security_review)
    workflow.add_node("handle_insufficient_evidence_or_model_error", handle_insufficient_evidence_or_model_error)
    workflow.add_node("persist_report_and_trace", persist_report_and_trace)

    # 2. Build Directed Edges
    workflow.set_entry_point("validate_input")

    # Edge 1: After input validation
    workflow.add_conditional_edges(
        "validate_input",
        route_after_input_validation,
        {
            "screen_input_for_injection": "screen_input_for_injection",
            "handle_insufficient_evidence_or_model_error": "handle_insufficient_evidence_or_model_error",
        }
    )

    # Edge 2: After input screening
    workflow.add_conditional_edges(
        "screen_input_for_injection",
        route_after_input_screening,
        {
            "extract_entities_and_indicators": "extract_entities_and_indicators",
            "handle_security_review": "handle_security_review",
        }
    )

    # Initial Retrieval Pipeline
    workflow.add_edge("extract_entities_and_indicators", "build_retrieval_query")
    workflow.add_edge("build_retrieval_query", "retrieve_attack_context")
    workflow.add_edge("retrieve_attack_context", "retrieve_d3fend_context")
    workflow.add_edge("retrieve_d3fend_context", "rank_and_deduplicate_candidates")
    workflow.add_edge("rank_and_deduplicate_candidates", "screen_retrieved_context")

    # Edge 3: After context screening (indirect injection check)
    workflow.add_conditional_edges(
        "screen_retrieved_context",
        route_after_context_screening,
        {
            "evaluate_evidence_gaps": "evaluate_evidence_gaps",
            "handle_security_review": "handle_security_review",
        }
    )

    # Evidence Assessment -> Investigation Decision
    workflow.add_edge("evaluate_evidence_gaps", "decide_investigation")

    # Edge 4: Investigation Decision conditional branch
    workflow.add_conditional_edges(
        "decide_investigation",
        route_after_investigation_decision,
        {
            "plan_investigation": "plan_investigation",
            "build_grounded_prompt": "build_grounded_prompt",
            "handle_security_review": "handle_security_review",
            "handle_insufficient_evidence_or_model_error": "handle_insufficient_evidence_or_model_error",
        }
    )

    # Investigation Loop Cycle: plan -> validate -> (execute OR exit) -> screen context (re-entry)
    workflow.add_edge("plan_investigation", "validate_investigation_plan")
    workflow.add_conditional_edges(
        "validate_investigation_plan",
        route_after_investigation_validation,
        {
            "execute_investigation": "execute_investigation",
            "build_grounded_prompt": "build_grounded_prompt",
            "handle_insufficient_evidence_or_model_error": "handle_insufficient_evidence_or_model_error",
        }
    )
    workflow.add_edge("execute_investigation", "screen_retrieved_context")

    # Report Synthesis and Output Validation Pipeline
    workflow.add_edge("build_grounded_prompt", "generate_structured_report")
    workflow.add_edge("generate_structured_report", "validate_report_and_citations")
    workflow.add_edge("validate_report_and_citations", "validate_output_safety")

    # Edge 5: After output safety validation
    workflow.add_conditional_edges(
        "validate_output_safety",
        route_after_output_safety,
        {
            "persist_report_and_trace": "persist_report_and_trace",
            "handle_security_review": "handle_security_review",
        }
    )

    workflow.add_edge("handle_security_review", "persist_report_and_trace")
    workflow.add_edge("handle_insufficient_evidence_or_model_error", "persist_report_and_trace")
    workflow.add_edge("persist_report_and_trace", END)

    return workflow.compile()


threat_analysis_app = create_threat_analysis_graph()
