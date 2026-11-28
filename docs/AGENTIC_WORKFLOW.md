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
    B --> C["Entity Extraction"]
    
    %% INITIAL RETRIEVAL
    C --> D["Initial ATT&CK Retrieval"]
    D --> E["Initial D3FEND Retrieval"]
    E --> F["Rank Candidates & Screen Evidence"]

    %% EVIDENCE ASSESSMENT
    F --> G["Evidence Assessment Agent"]

    %% DECISION GATEWAY
    G --> H{"Investigation Decision"}

    %% BOUNDED INVESTIGATION LOOP (MAX 2 CYCLES)
    H -- "Evidence Gaps Exist (CONTINUE)" --> I["Investigation Planning Agent"]
    I --> J["Validate Plan & Targets"]
    J --> K["Targeted ATT&CK / D3FEND Retrieval"]
    K --> L["Screen Retrieved Context"]
    L --> G

    %% TERMINAL REPORTING & GATES
    H -- "Evidence Sufficient (GENERATE_REPORT)" --> M["Generate Grounded Report"]
    H -- "Conflicts / Security Flag (NEEDS_HUMAN_REVIEW)" --> N["Security Analyst Review"]
    H -- "Benign / Out-of-Scope (STOP)" --> O["Insufficient Evidence Brief"]

    %% OUTPUT VALIDATION
    M --> P["Validate Report & Citations"]
    P --> Q["Output Safety Checks"]
    Q --> R["Persist Report & Execution Trace"]
    N --> R
    O --> R
```

---

## Workflow Step-by-Step

### 1. Initial Screening & Retrieval
- **Input Screening**: Screens advisory narrative for prompt injection and jailbreaks.
- **Initial Retrieval**: Queries ATT&CK and D3FEND using vector embeddings and cross-encoder reranking.
- **Candidate Screening**: Separates raw retrieved documents from trusted context to isolate indirect prompt injection.

### 2. Evidence Assessment (`evaluate_evidence_gaps`)
- Evaluates which attack tactics are supported by evidence and which are missing.
- Checks if D3FEND defensive countermeasures exist for identified techniques.
- Classifies evidence status: `SUFFICIENT`, `PARTIAL`, `INSUFFICIENT`, or `CONFLICTING`.

### 3. Investigation Decision (`decide_investigation`)
- **`CONTINUE`**: Evidence gaps remain and iteration count $< 2$.
- **`GENERATE_REPORT`**: All critical tactics supported, or maximum iterations reached with usable findings.
- **`NEEDS_HUMAN_REVIEW`**: Contradictory evidence detected requiring human intervention.
- **`STOP`**: Non-security / benign query; halts immediately with zero false positives.

### 4. Targeted Investigation Loop (Max 2 Cycles)
- **Planning**: Generates targeted search queries strictly for `ATTACK` or `D3FEND`.
- **Validation**: Enforces 5-query cap, length limits, target whitelist, and injection rejection.
- **Targeted Retrieval**: Queries existing retrieval services, deduplicates candidates, merges snippets, and updates coverage records.
- **Screening & Reassessment**: Context screening validates new snippets before reassessment.

### 5. Grounded Report Generation & Safety
- **Prompt Construction**: Uses only clean, verified evidence.
- **Synthesis & Citations**: Generates structured report with verified MITRE citations.
- **Output Safety**: Intercepts credential leaks, prompt extraction, and destructive commands.
- **Persistence**: Persists report and complete trace timeline to database.
