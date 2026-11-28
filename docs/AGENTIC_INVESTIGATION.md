# Agentic RAG Investigation Workflow (Phase 1)

> [!IMPORTANT]
> **Phase 1 Implementation Scope Notice**:
> This Phase 1 implementation operates strictly over existing **MITRE ATT&CK® and MITRE D3FEND™ knowledge sources**. It does **not** investigate live endpoint telemetry or integrate with EDR/SIEM systems. Endpoint and SIEM telemetry streaming will be introduced in a future development phase.

---

## 1. Why the Existing RAG Pipeline Was Extended

The baseline ITDR RAG Dashboard performed a linear, single-pass retrieval:
1. User submitted an advisory narrative or security alert.
2. The pipeline extracted explicit indicators, built a single vector query, and queried the knowledge base once.
3. The LLM synthesized a security brief based purely on whatever techniques were returned in that initial pass.

While effective for well-formed queries with explicit technique numbers, traditional single-pass RAG suffered from three key limitations:
- **Evidence Blind Spots**: Multi-stage identity attacks (e.g., initial access via valid accounts leading to execution, followed by credential dumping and persistence) often only matched the most prominent stage in vector space, omitting other critical attack stages.
- **Premature Conclusions**: When retrieval coverage was incomplete or noisy, single-pass RAG either produced hallucinations or immediately failed out via the insufficient evidence gate without attempting to find the missing context.
- **Static Retrieval**: The system had no capability to reflect on retrieved evidence, determine what was missing, and formulate targeted follow-up queries.

Phase 1 evolves the pipeline into an **Agentic RAG Investigation Workflow** using LangGraph, providing autonomous evidence gap analysis, targeted investigation planning, plan validation, and bounded iterative knowledge retrieval.

---

## 2. Difference Between Traditional RAG and Agentic RAG

| Architectural Dimension | Traditional ITDR RAG | Agentic ITDR RAG (Phase 1) |
| :--- | :--- | :--- |
| **Workflow Topology** | Linear directed acyclic pipeline (`A -> B -> C`) | Bounded iterative state machine with conditional cycles |
| **Evidence Reflection** | None; retrieves once and immediately synthesizes | Dedicated **Evidence Assessment Agent** analyzes coverage and gaps |
| **Follow-Up Retrieval** | None; static single query | **Investigation Planning Agent** formulates targeted queries |
| **Plan Validation** | Not applicable | Validates queries against strict target, count, and security constraints |
| **Decision Autonomy** | Hard-coded heuristic thresholding | **Investigation Decision Component** decides `CONTINUE`, `GENERATE_REPORT`, `NEEDS_HUMAN_REVIEW`, or `STOP` |
| **Iteration Bounds** | Exactly 1 retrieval pass | Maximum 2 additional targeted investigation cycles (`max_investigation_iterations = 2`) |
| **Operational Scope** | Knowledge retrieval | Bounded knowledge retrieval over ATT&CK and D3FEND |

---

## 3. Evidence Assessment Agent (`evaluate_evidence_gaps`)

The **Evidence Assessment Agent** is responsible for analytical reflection over retrieved evidence before report generation:
- **Candidate Analysis**: Reviews candidate ATT&CK techniques, tactics, descriptions, and similarity scores.
- **Defensive Alignment**: Verifies whether identified ATT&CK techniques have corresponding MITRE D3FEND countermeasures.
- **Narrative Coverage Audit**: Compares threat tactics described in the advisory narrative (e.g., execution, persistence, privilege escalation, credential access, lateral movement) against candidates to identify unaddressed attack stages.
- **Conflict Detection**: Scans for analytical contradictions between the advisory narrative and retrieved techniques (e.g. cloud identity IdP vs on-premises Active Directory mismatch, or mobile techniques returned for Domain Controller attacks).
- **Benign Query Detection**: Detects out-of-scope non-security queries (e.g., printer jams, loopback pings) to stop cleanly without hallucinating threat techniques.

### Structured Assessment Schema
The agent produces a typed `EvidenceAssessmentSchema`:
```json
{
  "evidence_status": "PARTIAL",
  "evidence_gaps": [
    {
      "gap": "Persistence evidence missing",
      "category": "persistence",
      "reason": "The advisory narrative describes persistence activity, but no retrieved candidate covers this tactic."
    },
    {
      "gap": "D3FEND defensive countermeasures missing",
      "category": "countermeasures",
      "reason": "Identified ATT&CK techniques lack mapped defensive countermeasure recommendations."
    }
  ],
  "supported_findings": [
    "Technique T1078 - Valid Accounts (Initial Access) identified as relevant MITRE knowledge reference (relevance: 0.95, 1 source).",
    "Technique T1003.001 - OS Credential Dumping: LSASS Memory (Credential Access) identified as relevant MITRE knowledge reference (relevance: 0.92, 1 source)."
  ],
  "conflicting_evidence": [],
  "assessment_reason": "Current context partially supports observed threat activity; 2 evidence gaps identified."
}
```

---

## 4. Investigation Planning Agent (`plan_investigation`)

When evidence gaps are identified, the **Investigation Planning Agent** translates them into concrete, targeted retrieval queries:
- **Restricted Targets**: Queries are directed strictly to supported knowledge catalogs:
  - `ATTACK`: Semantic technique search over MITRE ATT&CK enterprise techniques.
  - `D3FEND`: Defensive countermeasure mapping and semantic search over MITRE D3FEND.
- **Context Augmentation**: Formulates specific queries combining the missing tactic category with key narrative indicators (e.g. target hosts, accounts).
- **Safety Boundaries**: The planner **never** generates executable commands, SQL queries, arbitrary URLs, file paths, or external OSINT searches.
- **Deterministic Fallback**: Contains rule-based query synthesis so offline tests and CI/CD pipelines run without external LLM dependencies.

Example generated plan:
```json
{
  "investigation_queries": [
    {
      "query": "Active Directory scheduled task persistence techniques in identity environments",
      "target": "ATTACK",
      "reason": "Targeted search for missing persistence evidence"
    },
    {
      "query": "MITRE D3FEND countermeasures for OS Credential Dumping LSASS Memory",
      "target": "D3FEND",
      "reason": "Address countermeasure gap: Defensive countermeasures missing"
    }
  ],
  "plan_rationale": "Generated 2 targeted follow-up queries for cycle 1 addressing 2 evidence gaps.",
  "cycle_number": 1
}
```

---

## 5. Investigation Plan Validation (`validate_investigation_plan`)

Before any follow-up query is executed, it passes through a dedicated security, quality, and routing gate:
1. **Strict Pydantic Validation**: Every query object is validated using `InvestigationQuerySchema`.
2. **Target Constraint**: Target must be strictly `"ATTACK"` or `"D3FEND"`. Any other target is dropped.
3. **Query Length Bounds**: Must be between 3 and 300 characters.
4. **Command & Injection Defense**: Queries containing SQL keywords (`SELECT`, `UNION`, `DROP`, `DELETE`), shell utilities (`bash`, `curl`, `rm -rf`, `nc -e`), script execution tags, file traversal (`../`, `/etc/`, `file://`), or URLs are rejected.
5. **Deduplication**: Queries identical to searches already executed in previous cycles or duplicates within the current plan are pruned.
6. **Volume Cap**: Maximum of **5 queries per cycle**. Any excess queries are safely dropped.
7. **Empty/Rejected Plan Gate**: If plan validation produces 0 approved queries, the workflow **cannot** enter retrieval execution. It transitions directly to report generation (if candidate techniques already exist) or to the insufficient evidence brief.

---

## 6. Targeted Retrieval Execution (`execute_investigation`)

The **Targeted Retrieval Execution** component reuses existing `RetrievalService` and `VectorStoreService` infrastructure:
- **Provenance Preservation**: Preserves source chunk IDs, MITRE URLs, and excerpt citations.
- **Technique Deduplication**: Discovered candidates are matched by `technique_id`. If an existing technique is retrieved with a higher similarity score, the score and evidence snippets are merged rather than creating duplicate entries.
- **Safe Exception Handling**: Retrieval errors or timeouts are caught and logged; existing candidates are preserved without crashing the graph.
- **Coverage Re-Mapping**: Updates internal detection rule mappings (`coverage_records`) for newly discovered techniques.
- **Iteration Tracking**: Increments `investigation_iteration` (strictly capped at 2) and appends a canonical audit record to `investigation_history`.
- **Context Screening Hand-Off**: Outputs directly into `screen_retrieved_context`, ensuring that any new evidence passes through indirect prompt injection guardrails before reassessment. Earlier trusted context never overrides a security block.

---

## 7. Investigation Decision Component (`decide_investigation`)

Evaluates the latest evidence assessment, gap criticality, and iteration counters to determine the next transition:

| Decision | Condition | Next Node |
| :--- | :--- | :--- |
| **`CONTINUE`** | Evidence gaps remain AND `investigation_iteration < max_investigation_iterations` | `plan_investigation` |
| **`GENERATE_REPORT`** | Evidence is `SUFFICIENT`, OR iteration limit reached with verified candidates | `build_grounded_prompt` |
| **`NEEDS_HUMAN_REVIEW`** | `evidence_status == "CONFLICTING"` or critical guardrail violation | `handle_security_review` |
| **`STOP`** | Benign query with zero candidates, or iteration limit reached with 0 usable findings | `handle_insufficient_evidence_or_model_error` |

---

## 8. Bounded Iterative Retrieval Loop

To guarantee deterministic completion and avoid infinite loops or unbounded API usage:
- **Maximum Cycles**: `max_investigation_iterations = 2`.
- Initial retrieval is **Cycle 0** (baseline, does not count as an additional cycle).
- The agent may execute at most **two follow-up investigation cycles** (Cycle 1 and Cycle 2).
- Upon completing Cycle 2, `decide_investigation` is mathematically barred from selecting `CONTINUE`; it must transition to `GENERATE_REPORT` (documenting remaining uncertainties in the report) or `STOP`.

```text
Initial Retrieval (Cycle 0)
         │
         ▼
 Context Screening (Guardrail)
         │
         ▼
Evidence Assessment Agent ◄────────────────────────┐
         │                                         │
         ▼                                         │
Investigation Decision ────► [CONTINUE]            │
         │                        │                │
         │                        ▼                │
         │             Investigation Planning      │
         │                        │                │
         │                        ▼                │
         │               Plan Validation Gate      │
         │                   │          │          │
         │       [Approved]  ▼          ▼ [Empty/Rejected]
         │          Targeted Retrieval  Report Gen / Insufficient Brief
         │                   │
         │                   ▼
         │             Context Screening (Guardrail)
         │
         ├─────────────────► [GENERATE_REPORT] ──► Prompt Builder ──► Report Synthesis
         │
         ├─────────────────► [NEEDS_HUMAN_REVIEW] ──► Security Analyst Review
         │
         └─────────────────► [STOP] ──► Insufficient Evidence Handler
```


---

## 9. AI Security Guardrail Integration

The Agentic RAG workflow strictly maintains all multi-layer defense-in-depth guardrails:
1. **Input Guardrails**: Incoming advisory text is screened for direct prompt injection and jailbreaks before any retrieval or entity extraction occurs.
2. **Context Guardrails (Iterative Quarantine)**: Every retrieval cycle (initial and targeted) passes through `screen_retrieved_context`. Poisoned documents are quarantined into `quarantined_document_ids`.
3. **Telemetry Accumulation**: If a poisoned chunk is quarantined in Cycle 0, the analysis record permanently retains `SANITIZED` status, preventing subsequent clean queries from erasing the detection of adversarial context.
4. **Output Safety**: Generated reports pass through secret leakage scanning, prompt extraction defense, and MITRE taxonomy validation before persistence.

---

## 10. LangGraph State Fields

The `ThreatAnalysisState` includes the following typed investigation fields:

```python
class ThreatAnalysisState(TypedDict, total=False):
    # Agentic Investigation Telemetry & State (Phase 1)
    investigation_plan: Optional[Dict[str, Any]]
    investigation_queries: List[Dict[str, Any]]
    investigation_iteration: int            # 0, 1, 2
    max_investigation_iterations: int       # default: 2
    evidence_gaps: List[Dict[str, Any]]     # typed EvidenceGap list
    evidence_assessment: Optional[Dict[str, Any]]  # typed EvidenceAssessmentSchema dict
    investigation_history: List[Dict[str, Any]]    # audit timeline of executed cycles
    investigation_decision: Optional[str]   # CONTINUE, GENERATE_REPORT, NEEDS_HUMAN_REVIEW, STOP
    investigation_status: Optional[str]     # SUFFICIENT, PARTIAL, INSUFFICIENT, STOPPED, etc.
```

---

## 11. Complete 20-Node LangGraph Architecture

```mermaid
flowchart TD
    Start([User Threat Input]) --> Node1[1. validate_input]
    Node1 --> Edge1{Input Valid?}
    Edge1 -->|Error| Node19[19. handle_insufficient_evidence]
    Edge1 -->|Valid| Node2[2. screen_input_for_injection]

    Node2 --> Edge2{Direct Injection?}
    Edge2 -->|Suspicious / Blocked| Node18[18. handle_security_review]
    Edge2 -->|Clean / Quoted| Node3[3. extract_entities_and_indicators]

    Node3 --> Node4[4. build_retrieval_query]
    Node4 --> Node5[5. retrieve_attack_context]
    Node5 --> Node6[6. retrieve_d3fend_context]
    Node6 --> Node7[7. rank_and_deduplicate_candidates]
    Node7 --> Node8[8. screen_retrieved_context]

    Node8 --> Edge3{Poisoned Context?}
    Edge3 -->|All Quarantined| Node18
    Edge3 -->|Clean / Sanitized| Node9[9. evaluate_evidence_gaps]

    Node9 --> Node10[10. decide_investigation]

    Node10 --> Edge4{Investigation Decision}
    Edge4 -->|CONTINUE (Gaps & Iter < 2)| Node11[11. plan_investigation]
    Edge4 -->|GENERATE_REPORT| Node14[14. build_grounded_prompt]
    Edge4 -->|NEEDS_HUMAN_REVIEW| Node18
    Edge4 -->|STOP (Benign / Empty)| Node19

    Node11 --> Node12[12. validate_investigation_plan]
    Node12 --> Edge4b{Plan Valid?}
    Edge4b -->|Approved Queries| Node13[13. execute_investigation]
    Edge4b -->|Rejected / Empty (With Candidates)| Node14
    Edge4b -->|Rejected / Empty (No Candidates)| Node19
    Node13 --> Node8

    Node14 --> Node15[15. generate_structured_report]
    Node15 --> Node16[16. validate_report_and_citations]
    Node16 --> Node17[17. validate_output_safety]

    Node17 --> Edge5{Output Safe?}
    Edge5 -->|Unsafe / Leakage| Node18
    Edge5 -->|Verified / Repaired| Node20[20. persist_report_and_trace]

    Node18 --> Node20
    Node19 --> Node20
    Node20 --> EndNode([Completed Brief & Telemetry])
```

---

## 12. Walkthrough of an Example Investigation

### Incident Input
> *"Adversary gained initial access via compromised valid credentials (T1078.004). They performed memory injection on LSASS process (T1003.001) on DC-01. Following credential access, the actor established persistence via scheduled tasks and attempted lateral movement."*

1. **Cycle 0 (Initial Retrieval)**:
   - Initial vector search retrieves `T1078.004` (Valid Accounts: Cloud Accounts) and `T1003.001` (OS Credential Dumping: LSASS Memory).
   - Context screening verifies clean evidence.
2. **Evidence Assessment**:
   - Supported findings: `T1078.004` and `T1003.001`.
   - Identified gaps:
     - `Persistence evidence missing` (narrative mentions scheduled tasks).
     - `Lateral Movement evidence missing` (narrative mentions lateral movement).
     - `Defensive countermeasures missing` (no D3FEND mappings retrieved yet).
   - Evidence status: `PARTIAL`.
3. **Investigation Decision**:
   - `decision = CONTINUE` (iteration 0 < 2, 3 evidence gaps identified).
4. **Investigation Planning & Validation**:
   - Query 1: `"DC-01 scheduled task persistence techniques in identity environments"` (`ATTACK`).
   - Query 2: `"DC-01 lateral movement techniques in identity environments"` (`ATTACK`).
   - Query 3: `"MITRE D3FEND countermeasures for Valid Accounts OS Credential Dumping"` (`D3FEND`).
   - Validation passes all 3 queries.
5. **Targeted Retrieval & Screening (Cycle 1)**:
   - Retrieves `T1053.005` (Scheduled Task/Job) and `T1021.002` (SMB/Windows Admin Shares).
   - Retrieves `D3-MFA` and `D3-LSAAP` countermeasures.
   - Screened by guardrail and deduplicated into state.
6. **Reassessment & Decision**:
   - Evidence status: `SUFFICIENT`.
   - `decision = GENERATE_REPORT`.
7. **Report Synthesis**:
   - Report is generated with complete 4-stage attack narrative, authentic MITRE citations, and mapped D3FEND countermeasures.

---

## 13. Limitations of Phase 1

1. **Knowledge Catalog Scope Only**: The workflow queries stored MITRE ATT&CK and D3FEND knowledge bases. It does not pull live security alerts from endpoint sensors.
2. **Iteration Cap**: Bounded to 2 investigation cycles. If gaps remain after Cycle 2, report generation proceeds noting uncertainties rather than looping indefinitely.
3. **No Stateful Checkpointing**: Bounded execution completes within a single graph invocation without multi-day human-in-the-loop pauses (checkpointing will be considered in future phases).

---

## 14. Future EDR and SIEM Integration Roadmap (Phase 2+)

In subsequent phases, the Agentic Investigation Workflow will be extended to query enterprise security telemetry:
- **Phase 2 (EDR Telemetry Retrieval)**: Adding an `EDR` target to the Investigation Planning Agent to query process trees, DLL loads, and memory events via CrowdStrike Falcon / Microsoft Defender APIs.
- **Phase 3 (SIEM Event Correlation)**: Adding a `SIEM` target to query authentication logs, Kerberos ticket requests (Event ID 4768/4769), and directory replication traffic via Splunk / Sentinel.
- **Phase 4 (Automated Playbook Triggering)**: Recommending or staging SOAR remediation actions (e.g. revoking compromised sessions, resetting Kerberos passwords).
