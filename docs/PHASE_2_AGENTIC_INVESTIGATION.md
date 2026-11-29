# Phase 2: Agentic RAG Investigation with Mock EDR and SIEM Telemetry

## 1. Overview & Evolution

Phase 2 builds directly upon the Phase 1 LangGraph investigation workflow by enabling the agentic system to dynamically request and correlate simulated security telemetry:
- **Phase 1 Foundation**: Evaluates evidence sufficiency against MITRE ATT&CK reference procedures and MITRE D3FEND defensive countermeasures using bounded iterative retrieval (up to 3 cycles).
- **Phase 2 Evolution**: Extends the agent to identify missing endpoint telemetry and security alert correlations, formulate targeted queries with structured filters (`host`, `user`, `event_type`, `severity`), retrieve matching synthetic records via `MockEDRService` and `MockSIEMService`, normalize evidence, and distinguish observed events from reference knowledge in the final threat report.

---

## 2. Extended LangGraph State

The pipeline state (`ThreatAnalysisState`) in `backend/app/ai/state.py` is extended with six dedicated telemetry fields:

```python
class ThreatAnalysisState(TypedDict, total=False):
    # Phase 1 Core State
    advisory_text: str
    extracted_indicators: Dict[str, Any]
    candidate_techniques: List[Dict[str, Any]]
    d3fend_countermeasures: List[Dict[str, Any]]
    evidence_assessment: Dict[str, Any]
    evidence_gaps: List[Dict[str, Any]]
    investigation_plan: Dict[str, Any]
    investigation_queries: List[Dict[str, Any]]
    investigation_iteration: int
    investigation_history: List[Dict[str, Any]]
    investigation_decision: str
    
    # Phase 2 Telemetry Extensions
    selected_scenario_id: Optional[str]          # Active synthetic scenario ID
    mock_edr_events: List[Dict[str, Any]]        # Raw retrieved/seeded EDR records
    mock_siem_alerts: List[Dict[str, Any]]       # Raw retrieved/seeded SIEM alerts
    trusted_edr_events: List[Dict[str, Any]]     # Guardrail-verified clean EDR events
    trusted_siem_alerts: List[Dict[str, Any]]    # Guardrail-verified clean SIEM alerts
    normalized_evidence: List[Dict[str, Any]]    # Unified heterogeneous evidence collection
```

---

## 3. Investigation Nodes Workflow

```mermaid
sequenceDiagram
    autonumber
    participant Assessment as evaluate_evidence_gaps
    participant Decision as decide_investigation
    participant Planner as plan_investigation
    participant Validator as validate_investigation_plan
    participant Executor as execute_investigation
    participant Guardrails as screen_retrieved_context
    participant Generator as build_grounded_prompt

    Assessment->>Decision: EvidenceAssessment (SUFFICIENT / PARTIAL / CONFLICTING / INSUFFICIENT)
    alt Status == PARTIAL and iteration < max_iterations
        Decision->>Planner: Route to Planner
        Planner->>Validator: Planned Queries (Target: ATTACK, D3FEND, EDR, SIEM with filters)
        Validator->>Executor: Validated Queries (Reject injections, enforce 5 max)
        Executor->>Guardrails: Retrieve & Screen (MockEDRService, MockSIEMService, RetrievalService)
        Guardrails->>Assessment: Next Iteration Loop
    else Status == SUFFICIENT or iteration >= max_iterations
        Decision->>Generator: Synthesize Report with Telemetry Distinctions
    end
```

### 3.1 Node 1: `evaluate_evidence_gaps`
- **Telemetry Gap Detection**:
  - Checks if advisory describes process execution or script activity with concrete host observables without corresponding EDR telemetry (`endpoint_telemetry` gap).
  - Checks if advisory describes credential abuse, authentication anomalies, or lateral movement with user observables without corresponding SIEM alerts (`security_alert` gap).
- **Heterogeneous Normalization**: Automatically runs `EvidenceNormalizer.normalize_collection()` to aggregate ATT&CK candidates, D3FEND countermeasures, EDR events, and SIEM alerts into `normalized_evidence`.

### 3.2 Node 2: `decide_investigation`
- **Deterministic Routing**: Evaluates evidence completeness. Halts when all gaps are resolved, when maximum iterations are reached (default: 3), or when benign inputs are detected.

### 3.3 Node 3: `plan_investigation`
- **Target Allowlist**: Supports `ATTACK`, `D3FEND`, `EDR`, and `SIEM`.
- **Targeted Filter Formulation**:
  - When addressing `endpoint_telemetry` gaps: targets `EDR` with `filters={"host": target_host, "event_type": "process_execution"}`.
  - When addressing `security_alert` gaps: targets `SIEM` with `filters={"user": target_user, "severity": "HIGH,CRITICAL"}`.

### 3.4 Node 4: `validate_investigation_plan`
- **Strict Target Enforcement**: Drops queries targeting disallowed systems (e.g., `OS_COMMAND`, `INTERNAL_NETWORK`).
- **Filter Sanitization**: Screens all dictionary filter keys and values against `DISALLOWED_QUERY_PATTERNS` to prevent SQL injection, shell command execution, and URL redirection.

### 3.5 Node 5: `execute_investigation`
- **Multi-Service Dispatch**:
  - `target == "EDR"`: Calls `MockEDRService.search_events()` with query and structured filters.
  - `target == "SIEM"`: Calls `MockSIEMService.search_alerts()` with query and structured filters.
  - `target == "ATTACK"` / `"D3FEND"`: Calls `RetrievalService`.
- **Deduplication & Provenance**: Records `new_edr_events_count` and `new_siem_alerts_count` in `investigation_history`.

---

## 4. Grounded Report Synthesis with Observed Telemetry Distinctions

In `backend/app/ai/nodes/generation_nodes.py`:
1. **Context Separation**:
   - `### SIMULATED OBSERVED ENDPOINT & SIEM TELEMETRY` clearly sets apart observed facts (e.g., specific command lines, process handles, login alerts).
   - `### MITRE ATT&CK REFERENCE PROCEDURES` and `### MITRE D3FEND DEFENSIVE COUNTERMEASURES` provide taxonomy context.
2. **Citation Validation**:
   - Source mapping recognizes `edr-event-{eid}` with role `Simulated EDR Telemetry`.
   - Source mapping recognizes `siem-alert-{aid}` with role `Simulated SIEM Telemetry`.
3. **Mandatory Reporting Boundary**:
   - Executive summaries and incident overviews explicitly cite observed endpoint/SIEM events as **simulated incident telemetry**, preventing conflation with general reference threat intelligence.

---

## 5. REST API Endpoints

Mounted under `/api/mock-security/*` in `backend/app/api/mock_security.py`:

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/mock-security/health` | Service health status, counts of scenarios, EDR events, and SIEM alerts |
| `GET` | `/api/mock-security/scenarios` | Lists summaries of all 5 synthetic security scenarios |
| `GET` | `/api/mock-security/scenarios/{id}` | Retrieves complete scenario record with assets, EDR events, and SIEM alerts |
| `GET` | `/api/mock-security/edr/events/search` | Filters simulated EDR events by `query`, `host`, `user`, `event_type`, `severity` |
| `GET` | `/api/mock-security/siem/alerts/search` | Filters simulated SIEM alerts by `query`, `host`, `user`, `category`, `severity` |
| `GET` | `/api/mock-security/assets/{host}` | Retrieves simulated asset information (IP, OS, domain, DC status) |

---

## 6. Frontend Investigation Experience

In `frontend/src/screens/ThreatModelingWorkspace.jsx`:
1. **Scenario Selection Card (Step 1)**: Allows analysts to select one of the 5 synthetic scenarios to pre-populate threat advisories and seed telemetry context.
2. **Telemetry Badges**:
   - `SIMULATED TELEMETRY` visual badge with a distinct amber border and warning tooltip.
   - Investigation cycle pill display showing targets investigated: `ATTACK`, `D3FEND`, `EDR`, `SIEM`.
3. **Simulated Security Telemetry Card (Step 3)**:
   - Tabbed view for **EDR Events** and **SIEM Alerts** with full details (PID, command lines, access masks, alert categories).
   - **Unified Event Timeline**: A chronological, combined view of all EDR events and SIEM alerts color-coded by severity (`CRITICAL`, `HIGH`, `MEDIUM`).

---

## 7. Verification & Test Matrix

All tests execute cleanly without regressions:

| Test File | Total Tests | Pass Rate | Key Verification Focus |
| :--- | :--- | :--- | :--- |
| `test_mock_edr_service.py` | 9 | 100% | Search, host filtering, user filtering, host details, invariants |
| `test_mock_siem_service.py` | 10 | 100% | Alert search, category filtering, severity filtering, helpers |
| `test_evidence_normalizer.py` | 5 | 100% | Normalization across ATT&CK, D3FEND, EDR, SIEM; provenance |
| `test_phase2_agentic_investigation.py`| 5 | 100% | Gap detection, planning, validation, execution, guardrails, API |
| `test_agentic_investigation.py` | 40 | 100% | Phase 1 bounded loop, exact match boundary, decision routing |
| `test_security_evaluation_runner.py` | 32 | 100% | 20-case security benchmark, retrieval metrics, ungrounded rate |
| `test_ai_security_guardrails.py` | 32 | 100% | Direct & indirect prompt injection, monitor/enforce isolation |
| `frontend` (Vite 5.4.21) | Build | Clean (0 err)| Production bundle compilation, JSX component rendering |
