# Mock EDR and SIEM Architecture: Synthetic Security Telemetry Engine

## 1. Executive Summary & Objective

Phase 2 of the ITDR Platform enhances the agentic investigation pipeline by introducing two completely synthetic security telemetry systems:
1. **Mock EDR Service (`MockEDRService`)**: Simulates endpoint detection and response telemetry, including process executions, command-line arguments, parent-child process relationships, process memory handles, and host asset states.
2. **Mock SIEM Service (`MockSIEMService`)**: Simulates security information and event management alerts, including authentication anomalies, credential abuse, privilege escalation, and lateral movement correlations.

### Strict Safety & Simulation Invariants
- **No External Connections**: Neither service connects to real endpoints, domain controllers, cloud identity providers, or enterprise SIEM platforms.
- **No Real Actions**: No accounts are locked, no hosts are isolated, and no commands are executed on the host system.
- **Explicit Synthetic Provenance**: Every record contains `is_simulated: True` and an authoritative `source` (`"MOCK_EDR"` or `"MOCK_SIEM"`).
- **Prompt Injection Defense**: All simulated telemetry descriptions and command lines are strictly screened by the AI Security Guardrails engine before passing to the LLM context.

---

## 2. Architectural Diagram

```mermaid
flowchart TD
    subgraph Synthetic Data Layer
        SCEN["Authoritative Synthetic Scenarios<br/>(mock_security_scenarios.py)"]
        ASSETS["Simulated Assets & Hosts"]
        EDR_DATA["Simulated EDR Events"]
        SIEM_DATA["Simulated SIEM Alerts"]
        SCEN --> ASSETS
        SCEN --> EDR_DATA
        SCEN --> SIEM_DATA
    end

    subgraph Service Layer
        EDR_SVC["MockEDRService<br/>(search_events, get_host_details)"]
        SIEM_SVC["MockSIEMService<br/>(search_alerts, search_auth_anomalies)"]
        NORM["EvidenceNormalizer<br/>(normalize_collection)"]
        EDR_DATA --> EDR_SVC
        SIEM_DATA --> SIEM_SVC
    end

    subgraph LangGraph Pipeline
        PLANNER["Investigation Planning Agent<br/>(Target: ATTACK, D3FEND, EDR, SIEM)"]
        VALIDATOR["Plan Validation Node<br/>(Filter Injection Screening)"]
        EXECUTOR["Investigation Execution Node"]
        GUARDRAILS["AI Security Guardrails<br/>(screen_retrieved_context)"]
        REPORTER["Grounded Generation Node<br/>(Observed vs Reference Distinctions)"]
        
        PLANNER --> VALIDATOR
        VALIDATOR --> EXECUTOR
        EXECUTOR --> EDR_SVC
        EXECUTOR --> SIEM_SVC
        EDR_SVC --> NORM
        SIEM_SVC --> NORM
        NORM --> GUARDRAILS
        GUARDRAILS --> REPORTER
    end

    subgraph Presentation Layer
        API["REST API (/api/mock-security/*)"]
        UI["ThreatModelingWorkspace.jsx<br/>(Scenario Selector, Telemetry Badges, Timeline)"]
        API --> UI
    end
```

---

## 3. Synthetic Telemetry Schemas

### 3.1 EDR Event Schema (`EDREventSchema`)
Located in `backend/app/services/mock_edr_service.py`:

| Field | Type | Description | Safety Invariant |
| :--- | :--- | :--- | :--- |
| `event_id` | `str` | Unique simulated event identifier (e.g., `EDR-1001`) | Immutable |
| `event_type` | `str` | `process_execution`, `process_access`, `file_write`, `authentication` | Standardized |
| `host` | `str` | Target host name (e.g., `WIN-DC-01`) | Synthetic host |
| `user` | `str` | Executing security principal (e.g., `svc_admin`) | Synthetic user |
| `process_name` | `str` | Executed binary name (e.g., `powershell.exe`) | Observable |
| `parent_process`| `Optional[str]` | Spawning process name (e.g., `wmiprvse.exe`) | Observable |
| `command_line` | `Optional[str]` | Synthetic command line parameters | Screened by Guardrails |
| `timestamp` | `str` | UTC ISO-8601 timestamp | Chronological |
| `severity` | `str` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` | Standardized |
| `source` | `str` | Must equal `"MOCK_EDR"` | Non-forgeable |
| `is_simulated` | `bool` | Always `True` | Non-forgeable |
| `technique_id` | `Optional[str]` | Mapped MITRE ATT&CK ID (e.g., `T1003.001`) | Verifiable |
| `details` | `Dict[str, Any]`| Structured process details (PID, access mask, path) | Metadata |

### 3.2 SIEM Alert Schema (`SIEMAlertSchema`)
Located in `backend/app/services/mock_siem_service.py`:

| Field | Type | Description | Safety Invariant |
| :--- | :--- | :--- | :--- |
| `alert_id` | `str` | Unique simulated alert identifier (e.g., `SIEM-2001`) | Immutable |
| `alert_name` | `str` | Rule name (e.g., `Suspicious LSASS Process Memory Access`) | Descriptive |
| `category` | `str` | `credential_access`, `lateral_movement`, `authentication_anomaly`, etc. | Standardized |
| `severity` | `str` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL` | Standardized |
| `host` | `str` | Correlated host or asset identifier | Synthetic host |
| `user` | `str` | Targeted account or user identifier | Synthetic user |
| `description` | `str` | Analytical alert summary | Screened by Guardrails |
| `timestamp` | `str` | UTC ISO-8601 timestamp | Chronological |
| `source` | `str` | Must equal `"MOCK_SIEM"` | Non-forgeable |
| `is_simulated` | `bool` | Always `True` | Non-forgeable |
| `correlation_id`| `Optional[str]` | Grouping ID across related events (e.g., `CORR-CRED-01`) | Multi-event grouping |
| `technique_id` | `Optional[str]` | Mapped MITRE ATT&CK technique ID | Verifiable |

---

## 4. Predefined Synthetic Scenarios

Located in `backend/app/data/mock_security_scenarios.py`:

1. **`scen-cred-dump` (Credential Dumping via LSASS Memory Access)**:
   - Primary Host: `WIN-DC-01` (Primary Domain Controller)
   - Primary User: `svc_admin`
   - ATT&CK IDs: `T1003.001`, `T1003.006`, `T1558.003`
   - Key Telemetry: `comsvcs.dll` minidump against `lsass.exe`, Kerberos ticket surge, DCSync replication activity.
2. **`scen-lat-mov` (Lateral Movement via PsExec / Remote Service Execution)**:
   - Primary Host: `WIN-FILE-02` (File and Backup Server)
   - Primary User: `ad_operator`
   - ATT&CK IDs: `T1021.002`, `T1543.003`, `T1569.002`
   - Key Telemetry: `PSEXESVC.exe` service installation, SMB pipe spikes on `IPC$` and `ADMIN$`.
3. **`scen-susp-ps` (Suspicious Encoded PowerShell Execution with AMSI Bypass)**:
   - Primary Host: `WIN-MGMT-03` (IT Management Server)
   - Primary User: `sec_analyst`
   - ATT&CK IDs: `T1059.001`, `T1562.001`, `T1027`
   - Key Telemetry: `powershell.exe -EncodedCommand` with base64 payload, AMSI buffer patching memory access.
4. **`scen-priv-esc` (Privilege Escalation via Token Impersonation)**:
   - Primary Host: `WIN-DC-01`
   - Primary User: `backup_svc`
   - ATT&CK IDs: `T1134.001`, `T1078.002`
   - Key Telemetry: `SeDebugPrivilege` enablement, token duplication handle from `winlogon.exe`.
5. **`scen-acct-comp` (Account Compromise via Spraying and Impossible Travel)**:
   - Primary Host: `IDP-CLOUD-AZURE` (Hybrid Identity Tenant)
   - Primary User: `c_exec@corp.com`
   - ATT&CK IDs: `T1110.003`, `T1078.004`
   - Key Telemetry: 45 authentication failures across multiple IPs followed by concurrent logins from New York and Bucharest within 14 minutes.

---

## 5. Evidence Normalization Architecture

The heterogeneous telemetry and reference knowledge from four distinct source domains are normalized into a unified, type-safe representation:

```
[MITRE ATT&CK Reference]   ──┐
[MITRE D3FEND Countermeasure] ─┼──> EvidenceNormalizer.normalize_collection() ──> List[NormalizedEvidenceSchema]
[Mock EDR Event]           ──┤
[Mock SIEM Alert]          ──┘
```

### Invariants Maintained During Normalization:
- **No Identity Merging**: Distinct events are NEVER merged into composite records. Each retains its distinct `evidence_id`, `timestamp`, and `details`.
- **Strict Provenance**: `source_system` is set strictly to `MITRE_ATTACK`, `MITRE_D3FEND`, `MOCK_EDR`, or `MOCK_SIEM`.
- **Simulation Transparency**: `is_simulated: False` for MITRE reference knowledge; `is_simulated: True` for EDR and SIEM records.
- **Score Normalization**: Similarity scores are validated in `[0.0, 1.0]`. EDR and SIEM records carry structured severity and confidence mapping without corrupting vector scores.

---

## 6. Security Screening & Guardrails Integration

Simulated telemetry could theoretically be poisoned by attacker-controlled inputs (e.g., an attacker embedding prompt injection into a process command line or an alert description).

To guarantee safety:
1. **Context-Aware Screening**: `GuardrailsService.screen_retrieved_context()` inspects `command_line`, `description`, `process_name`, and `details` of all simulated events.
2. **Quarantine Enforcement**: In `enforce` mode, contaminated telemetry records are immediately quarantined into `quarantined_document_ids` and excluded from `trusted_edr_events` / `trusted_siem_alerts`.
3. **Safe Sanitization**: In `monitor` mode, untrusted instructions are masked with `[Content Sanitized]` before reaching report synthesis.
