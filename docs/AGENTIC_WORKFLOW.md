# ITDR Agentic RAG Investigation Workflow (Phase 1)

> [!NOTE]
> **Scope Notice:**
> **This Phase 1 implementation uses existing ATT&CK and D3FEND knowledge sources. It does not investigate actual endpoint telemetry or integrate with EDR/SIEM systems.**

---

## Simplified Workflow Architecture

```mermaid
flowchart TD
    %% INPUT & GUARDRAILS
    A["Advisory Input"] --> B["Input Injection Guardrail"]
    B -- "High Risk Injection (Enforce Mode)" --> N["Security Analyst Review"]
    B -- "Clean / Monitored" --> C["Entity Extraction"]
    
    %% INITIAL RETRIEVAL
    C --> D["Initial ATT&CK Retrieval"]
    D --> E["Initial D3FEND Retrieval"]
    E --> F["Rank Candidates & Screen Evidence"]
    F -- "All Context Quarantined (Enforce Mode)" --> N

    %% EVIDENCE ASSESSMENT
    F --> G["Evidence Assessment Agent"]

    %% DECISION GATEWAY
    G --> H{"Investigation Decision"}

    %% BOUNDED INVESTIGATION LOOP (MAX 2 CYCLES)
    H -- "Evidence Gaps Exist (CONTINUE)" --> I["Investigation Planning Agent"]
    I --> J["Validate Plan & Targets"]
    
    %% PLAN VALIDATION GATE
    J -- "Valid Queries Approved" --> K["Targeted ATT&CK / D3FEND Retrieval"]
    J -- "Plan Rejected / Empty (With Candidates)" --> M["Generate Grounded Report"]
    J -- "Plan Rejected / Empty (No Candidates)" --> O["Insufficient Evidence Brief"]

    K --> F

    %% TERMINAL REPORTING & GATES
    H -- "Evidence Grounded (GENERATE_REPORT)" --> M
    H -- "Conflicts / Security Flag (NEEDS_HUMAN_REVIEW)" --> N
    H -- "Benign / Out-of-Scope (STOP)" --> O

    %% OUTPUT VALIDATION
    M --> P["Validate Report & Citations"]
    P --> Q["Output Safety Checks"]
    Q -- "Unsafe / Ungrounded (Enforce Mode)" --> N
    Q -- "Verified / Monitored" --> R["Persist Report & Execution Trace"]
    N --> R
    O --> R
```

---

## Workflow Step-by-Step

### 1. Initial Screening & Retrieval
- **Input Screening**: Screens advisory narrative for prompt injection and jailbreaks. High-risk inputs divert directly to security review in enforce mode.
- **Initial Retrieval**: Queries ATT&CK and D3FEND using vector embeddings and cross-encoder reranking.
- **Candidate Screening**: Separates raw retrieved documents from trusted context to isolate indirect prompt injection. If all evidence is poisoned in enforce mode, diverts to security review.

### 2. Evidence Assessment (`evaluate_evidence_gaps`)
- Evaluates candidate ATT&CK techniques, verifying identifiable technique IDs (`T\d{4}`) and valid similarity scores.
- Verifies supporting evidence snippets and source IDs without claiming a MITRE reference proves an actual security event occurred.
- Checks if D3FEND defensive countermeasures exist for identified techniques using actual retrieved mappings.
- Distinguishes domain/architecture conflicts (e.g., cloud vs on-prem, Windows domain controller vs mobile tracking) from missing evidence.
- Classifies evidence status: `SUFFICIENT`, `PARTIAL`, `INSUFFICIENT`, or `CONFLICTING`. Empty or irrelevant retrieval results cannot produce a `SUFFICIENT` assessment.

### 3. Investigation Decision (`decide_investigation`)
- **`CONTINUE`**: Valid evidence gaps exist and investigation iteration count $< 2$.
- **`GENERATE_REPORT`**: Evidence is sufficiently grounded, or maximum iterations reached with usable findings (unresolved gaps noted in brief).
- **`NEEDS_HUMAN_REVIEW`**: Contradictory evidence detected requiring human intervention.
- **`STOP`**: Non-security / benign query; halts immediately with zero false positives.

### 4. Investigation Planning & Validation Gate
- **Planning (`plan_investigation`)**: Formulates targeted search queries strictly directed to `ATTACK` or `D3FEND`. Deduplicates against history.
- **Plan Validation (`validate_investigation_plan`)**: Enforces strict Pydantic schema validation, 5-query cap, length limits (3–300 chars), target whitelist (`ATTACK` or `D3FEND` only), history deduplication, and injection protection (blocks SQL injection, shell syntax, URLs, and path traversal).
- **Validation Routing Gate**: If a plan is rejected or empty, it cannot enter retrieval execution. It proceeds directly to report generation (if candidates exist) or insufficient evidence brief.

### 5. Targeted Retrieval Execution (`execute_investigation`)
- Reuses existing ATT&CK and D3FEND retrieval services with safe exception handling.
- Deduplicates candidates and merges evidence snippets while preserving source provenance.
- Bounded to at most 2 additional investigation cycles (`max_investigation_iterations = 2`).
- Re-evaluates detection rule coverage and logs canonical history records.
- Pipes directly into context screening (`screen_retrieved_context`) where earlier trusted context never overrides a security block.

### 6. Grounded Report Generation & Safety
- **Prompt Construction**: Uses only clean, verified evidence.
- **Synthesis & Citations**: Generates structured report with verified MITRE citations.
- **Output Safety**: Intercepts credential leaks, prompt extraction, and destructive commands. Diverts to security review in enforce mode.
- **Persistence**: Persists report and complete trace timeline to database.
