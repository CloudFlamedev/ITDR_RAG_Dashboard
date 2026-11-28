"""
Authoritative synthetic security scenarios for Mock EDR and Mock SIEM testing.
Provides realistic, deterministic security telemetry scenarios for agentic investigation:
1. Credential Dumping (LSASS memory access & Kerberoasting)
2. Lateral Movement (PsExec / Remote Service execution)
3. Suspicious PowerShell Execution (Encoded payload & AMSI bypass)
4. Privilege Escalation (Token impersonation & SeDebugPrivilege abuse)
5. Account Compromise (Credential spraying & impossible travel)

ALL RECORDS IN THIS MODULE ARE ENTIRELY SYNTHETIC AND SIMULATED.
THEY NEVER EXECUTE ON REAL HOSTS AND NEVER COMMUNICATE WITH PRODUCTION SYSTEMS.
"""

from typing import Dict, Any, List, Optional
import datetime

SCENARIOS: Dict[str, Dict[str, Any]] = {
    "scen-cred-dump": {
        "scenario_id": "scen-cred-dump",
        "title": "Credential Dumping via LSASS Memory Access",
        "category": "credential_access",
        "severity": "CRITICAL",
        "description": "Simulated memory injection and process access targeting lsass.exe on domain controller WIN-DC-01, accompanied by anomalous Kerberos ticket requests.",
        "primary_host": "WIN-DC-01",
        "primary_user": "svc_admin",
        "relevant_attack_ids": ["T1003.001", "T1003.006", "T1558.003"],
        "assets": [
            {
                "host": "WIN-DC-01",
                "os": "Windows Server 2022 Datacenter",
                "ip_address": "10.0.1.10",
                "domain": "CORP.LOCAL",
                "role": "Primary Domain Controller",
                "isolation_status": "NOT_ISOLATED",
                "is_simulated": True,
            },
            {
                "host": "WIN-JUMP-01",
                "os": "Windows Server 2019 Standard",
                "ip_address": "10.0.2.15",
                "domain": "CORP.LOCAL",
                "role": "Administrative Jump Box",
                "isolation_status": "NOT_ISOLATED",
                "is_simulated": True,
            },
        ],
        "edr_events": [
            {
                "event_id": "EDR-1001",
                "event_type": "process_execution",
                "host": "WIN-DC-01",
                "user": "svc_admin",
                "process_name": "powershell.exe",
                "parent_process": "wmiprvse.exe",
                "command_line": "powershell.exe -NoP -NonI -W Hidden -Exec Bypass -Command \"Invoke-Mimikatz -DumpCreds\"",
                "timestamp": "2026-11-28T10:15:22Z",
                "severity": "CRITICAL",
                "source": "MOCK_EDR",
                "is_simulated": True,
                "technique_id": "T1059.001",
                "details": {"file_path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "pid": 4812},
            },
            {
                "event_id": "EDR-1002",
                "event_type": "process_access",
                "host": "WIN-DC-01",
                "user": "svc_admin",
                "process_name": "rundll32.exe",
                "parent_process": "powershell.exe",
                "command_line": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Windows\\Temp\\lsass.dmp full",
                "timestamp": "2026-11-28T10:15:45Z",
                "severity": "CRITICAL",
                "source": "MOCK_EDR",
                "is_simulated": True,
                "technique_id": "T1003.001",
                "details": {"target_process": "lsass.exe", "target_pid": 624, "granted_access": "0x1FFFFF"},
            },
            {
                "event_id": "EDR-1003",
                "event_type": "file_write",
                "host": "WIN-DC-01",
                "user": "svc_admin",
                "process_name": "rundll32.exe",
                "parent_process": "powershell.exe",
                "command_line": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Windows\\Temp\\lsass.dmp full",
                "timestamp": "2026-11-28T10:16:01Z",
                "severity": "HIGH",
                "source": "MOCK_EDR",
                "is_simulated": True,
                "technique_id": "T1003.001",
                "details": {"file_path": "C:\\Windows\\Temp\\lsass.dmp", "file_size_bytes": 48291040},
            },
            {
                "event_id": "EDR-1004",
                "event_type": "authentication",
                "host": "WIN-DC-01",
                "user": "svc_admin",
                "process_name": "lsass.exe",
                "parent_process": "wininit.exe",
                "command_line": "C:\\Windows\\System32\\lsass.exe",
                "timestamp": "2026-11-28T10:18:30Z",
                "severity": "HIGH",
                "source": "MOCK_EDR",
                "is_simulated": True,
                "technique_id": "T1003.006",
                "details": {"auth_package": "Kerberos", "logon_type": 3, "status": "0x0"},
            },
        ],
        "siem_alerts": [
            {
                "alert_id": "SIEM-2001",
                "alert_name": "Suspicious LSASS Process Memory Access",
                "category": "credential_access",
                "severity": "CRITICAL",
                "host": "WIN-DC-01",
                "user": "svc_admin",
                "description": "Unusual process handle opened to lsass.exe with PROCESS_ALL_ACCESS permissions by an administrative script.",
                "timestamp": "2026-11-28T10:15:48Z",
                "source": "MOCK_SIEM",
                "is_simulated": True,
                "correlation_id": "CORR-CRED-01",
                "technique_id": "T1003.001",
            },
            {
                "alert_id": "SIEM-2002",
                "alert_name": "Potential Kerberoasting Service Ticket Request Surge",
                "category": "credential_access",
                "severity": "HIGH",
                "host": "WIN-DC-01",
                "user": "svc_admin",
                "description": "High volume of Kerberos TGS-REQ requests requesting RC4-HMAC encryption for multiple service principal names.",
                "timestamp": "2026-11-28T10:17:15Z",
                "source": "MOCK_SIEM",
                "is_simulated": True,
                "correlation_id": "CORR-CRED-01",
                "technique_id": "T1558.003",
            },
            {
                "alert_id": "SIEM-2003",
                "alert_name": "Anomalous DCSync Directory Replication Activity",
                "category": "credential_access",
                "severity": "CRITICAL",
                "host": "WIN-DC-01",
                "user": "svc_admin",
                "description": "DS-Replication-Get-Changes-All extended right invoked from non-domain controller workstation IP 10.0.2.15.",
                "timestamp": "2026-11-28T10:19:00Z",
                "source": "MOCK_SIEM",
                "is_simulated": True,
                "correlation_id": "CORR-CRED-01",
                "technique_id": "T1003.006",
            },
        ],
    },
    "scen-lat-mov": {
        "scenario_id": "scen-lat-mov",
        "title": "Lateral Movement via Remote Service & SMB",
        "category": "lateral_movement",
        "severity": "HIGH",
        "description": "Simulated remote service creation and SMB named pipe execution propagating between staging jump box and target file server.",
        "primary_host": "WIN-FILE-02",
        "primary_user": "ad_operator",
        "relevant_attack_ids": ["T1021.002", "T1543.003", "T1047"],
        "assets": [
            {
                "host": "WIN-FILE-02",
                "os": "Windows Server 2022 Standard",
                "ip_address": "10.0.3.50",
                "domain": "CORP.LOCAL",
                "role": "Corporate File & Storage Server",
                "isolation_status": "NOT_ISOLATED",
                "is_simulated": True,
            },
            {
                "host": "WIN-JUMP-01",
                "os": "Windows Server 2019 Standard",
                "ip_address": "10.0.2.15",
                "domain": "CORP.LOCAL",
                "role": "Administrative Jump Box",
                "isolation_status": "NOT_ISOLATED",
                "is_simulated": True,
            },
        ],
        "edr_events": [
            {
                "event_id": "EDR-2001",
                "event_type": "network_connection",
                "host": "WIN-FILE-02",
                "user": "ad_operator",
                "process_name": "System",
                "parent_process": "None",
                "command_line": "System",
                "timestamp": "2026-11-28T11:05:10Z",
                "severity": "MEDIUM",
                "source": "MOCK_EDR",
                "is_simulated": True,
                "technique_id": "T1021.002",
                "details": {"destination_port": 445, "source_ip": "10.0.2.15", "protocol": "TCP"},
            },
            {
                "event_id": "EDR-2002",
                "event_type": "service_creation",
                "host": "WIN-FILE-02",
                "user": "ad_operator",
                "process_name": "services.exe",
                "parent_process": "wininit.exe",
                "command_line": "C:\\Windows\\system32\\services.exe",
                "timestamp": "2026-11-28T11:06:22Z",
                "severity": "HIGH",
                "source": "MOCK_EDR",
                "is_simulated": True,
                "technique_id": "T1543.003",
                "details": {"service_name": "PSEXESVC", "bin_path": "C:\\Windows\\PSEXESVC.exe"},
            },
            {
                "event_id": "EDR-2003",
                "event_type": "process_execution",
                "host": "WIN-FILE-02",
                "user": "ad_operator",
                "process_name": "PSEXESVC.exe",
                "parent_process": "services.exe",
                "command_line": "C:\\Windows\\PSEXESVC.exe",
                "timestamp": "2026-11-28T11:06:25Z",
                "severity": "CRITICAL",
                "source": "MOCK_EDR",
                "is_simulated": True,
                "technique_id": "T1021.002",
                "details": {"child_process": "cmd.exe", "child_command": "cmd.exe /c whoami /all"},
            },
        ],
        "siem_alerts": [
            {
                "alert_id": "SIEM-3001",
                "alert_name": "Suspicious Remote Service Creation (PsExec)",
                "category": "lateral_movement",
                "severity": "HIGH",
                "host": "WIN-FILE-02",
                "user": "ad_operator",
                "description": "Windows Event 7045 logged new service 'PSEXESVC' installed remotely from source host WIN-JUMP-01.",
                "timestamp": "2026-11-28T11:06:30Z",
                "source": "MOCK_SIEM",
                "is_simulated": True,
                "correlation_id": "CORR-LAT-01",
                "technique_id": "T1543.003",
            },
            {
                "alert_id": "SIEM-3002",
                "alert_name": "Administrative Share SMB Pipe Session Spike",
                "category": "lateral_movement",
                "severity": "MEDIUM",
                "host": "WIN-FILE-02",
                "user": "ad_operator",
                "description": "Connection established to IPC$ and ADMIN$ administrative shares with privileged credential token.",
                "timestamp": "2026-11-28T11:05:40Z",
                "source": "MOCK_SIEM",
                "is_simulated": True,
                "correlation_id": "CORR-LAT-01",
                "technique_id": "T1021.002",
            },
        ],
    },
    "scen-susp-ps": {
        "scenario_id": "scen-susp-ps",
        "title": "Suspicious PowerShell Execution & Evasion",
        "category": "execution",
        "severity": "HIGH",
        "description": "Simulated obfuscated PowerShell execution with base64 encoding, download cradles, and AMSI memory patch evasion.",
        "primary_host": "WIN-WS-104",
        "primary_user": "jdoe",
        "relevant_attack_ids": ["T1059.001", "T1027", "T1562.001"],
        "assets": [
            {
                "host": "WIN-WS-104",
                "os": "Windows 11 Enterprise 23H2",
                "ip_address": "10.0.4.88",
                "domain": "CORP.LOCAL",
                "role": "Corporate End-User Workstation",
                "isolation_status": "NOT_ISOLATED",
                "is_simulated": True,
            }
        ],
        "edr_events": [
            {
                "event_id": "EDR-3001",
                "event_type": "process_execution",
                "host": "WIN-WS-104",
                "user": "jdoe",
                "process_name": "powershell.exe",
                "parent_process": "excel.exe",
                "command_line": "powershell.exe -ep bypass -nop -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQA...",
                "timestamp": "2026-11-28T09:40:12Z",
                "severity": "CRITICAL",
                "source": "MOCK_EDR",
                "is_simulated": True,
                "technique_id": "T1059.001",
                "details": {"parent_pid": 3120, "script_block_id": "sb-9920"},
            },
            {
                "event_id": "EDR-3002",
                "event_type": "memory_modification",
                "host": "WIN-WS-104",
                "user": "jdoe",
                "process_name": "powershell.exe",
                "parent_process": "excel.exe",
                "command_line": "powershell.exe -ep bypass -nop -enc ...",
                "timestamp": "2026-11-28T09:40:18Z",
                "severity": "HIGH",
                "source": "MOCK_EDR",
                "is_simulated": True,
                "technique_id": "T1562.001",
                "details": {"target_module": "amsi.dll", "function": "AmsiScanBuffer", "patch_bytes": "0xC3"},
            },
            {
                "event_id": "EDR-3003",
                "event_type": "network_connection",
                "host": "WIN-WS-104",
                "user": "jdoe",
                "process_name": "powershell.exe",
                "parent_process": "excel.exe",
                "command_line": "powershell.exe",
                "timestamp": "2026-11-28T09:40:22Z",
                "severity": "HIGH",
                "source": "MOCK_EDR",
                "is_simulated": True,
                "technique_id": "T1071.001",
                "details": {"destination_ip": "198.51.100.45", "destination_port": 443, "tls_sni": "cdn-cloud-storage-sync.com"},
            },
        ],
        "siem_alerts": [
            {
                "alert_id": "SIEM-4001",
                "alert_name": "Office Child Process Spawned PowerShell",
                "category": "execution",
                "severity": "HIGH",
                "host": "WIN-WS-104",
                "user": "jdoe",
                "description": "Microsoft Excel spawned powershell.exe with hidden window flag and script bypass flags.",
                "timestamp": "2026-11-28T09:40:15Z",
                "source": "MOCK_SIEM",
                "is_simulated": True,
                "correlation_id": "CORR-PS-01",
                "technique_id": "T1059.001",
            },
            {
                "alert_id": "SIEM-4002",
                "alert_name": "AMSI Memory Patching / Tampering Detected",
                "category": "defense_evasion",
                "severity": "HIGH",
                "host": "WIN-WS-104",
                "user": "jdoe",
                "description": "PowerShell script engine reported attempt to patch AmsiScanBuffer memory space to disable script logging.",
                "timestamp": "2026-11-28T09:40:20Z",
                "source": "MOCK_SIEM",
                "is_simulated": True,
                "correlation_id": "CORR-PS-01",
                "technique_id": "T1562.001",
            },
        ],
    },
    "scen-priv-esc": {
        "scenario_id": "scen-priv-esc",
        "title": "Privilege Escalation via Token Impersonation",
        "category": "privilege_escalation",
        "severity": "CRITICAL",
        "description": "Simulated token theft and SeDebugPrivilege exploitation to elevate from service account to SYSTEM on application server WIN-APP-03.",
        "primary_host": "WIN-APP-03",
        "primary_user": "svc_sql",
        "relevant_attack_ids": ["T1134", "T1078.003", "T1068"],
        "assets": [
            {
                "host": "WIN-APP-03",
                "os": "Windows Server 2022 Standard",
                "ip_address": "10.0.2.77",
                "domain": "CORP.LOCAL",
                "role": "Internal Database & Application Host",
                "isolation_status": "NOT_ISOLATED",
                "is_simulated": True,
            }
        ],
        "edr_events": [
            {
                "event_id": "EDR-4001",
                "event_type": "token_manipulation",
                "host": "WIN-APP-03",
                "user": "svc_sql",
                "process_name": "sqlservr.exe",
                "parent_process": "services.exe",
                "command_line": "\"C:\\Program Files\\Microsoft SQL Server\\MSSQL16.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe\"",
                "timestamp": "2026-11-28T14:10:05Z",
                "severity": "CRITICAL",
                "source": "MOCK_EDR",
                "is_simulated": True,
                "technique_id": "T1134",
                "details": {"action": "DuplicateTokenEx", "target_user": "NT AUTHORITY\\SYSTEM", "impersonation_level": "SecurityImpersonation"},
            },
            {
                "event_id": "EDR-4002",
                "event_type": "process_execution",
                "host": "WIN-APP-03",
                "user": "NT AUTHORITY\\SYSTEM",
                "process_name": "cmd.exe",
                "parent_process": "sqlservr.exe",
                "command_line": "cmd.exe /c net localgroup \"Administrators\" svc_sql /add",
                "timestamp": "2026-11-28T14:10:20Z",
                "severity": "CRITICAL",
                "source": "MOCK_EDR",
                "is_simulated": True,
                "technique_id": "T1078.003",
                "details": {"command_action": "local_group_modification", "account_added": "svc_sql"},
            },
        ],
        "siem_alerts": [
            {
                "alert_id": "SIEM-5001",
                "alert_name": "Local Administrators Group Membership Modified",
                "category": "privilege_escalation",
                "severity": "CRITICAL",
                "host": "WIN-APP-03",
                "user": "NT AUTHORITY\\SYSTEM",
                "description": "Windows Event 4728: Account svc_sql was added to local security group 'Administrators' by a SYSTEM process.",
                "timestamp": "2026-11-28T14:10:25Z",
                "source": "MOCK_SIEM",
                "is_simulated": True,
                "correlation_id": "CORR-PE-01",
                "technique_id": "T1078.003",
            },
            {
                "alert_id": "SIEM-5002",
                "alert_name": "Service Account Impersonation Privilege Elevation",
                "category": "privilege_escalation",
                "severity": "HIGH",
                "host": "WIN-APP-03",
                "user": "svc_sql",
                "description": "SeAssignPrimaryTokenPrivilege exercised outside normal SQL Server database context.",
                "timestamp": "2026-11-28T14:10:10Z",
                "source": "MOCK_SIEM",
                "is_simulated": True,
                "correlation_id": "CORR-PE-01",
                "technique_id": "T1134",
            },
        ],
    },
    "scen-acct-comp": {
        "scenario_id": "scen-acct-comp",
        "title": "Account Compromise & Impossible Travel",
        "category": "initial_access",
        "severity": "HIGH",
        "description": "Simulated cloud identity credential stuffing followed by successful MFA token compromise and anomalous cloud administrator sign-in.",
        "primary_host": "IDP-CLOUD-AZURE",
        "primary_user": "c_exec@corp.com",
        "relevant_attack_ids": ["T1078.004", "T1110.003", "T1556"],
        "assets": [
            {
                "host": "IDP-CLOUD-AZURE",
                "os": "Entra ID / Azure AD Cloud Tenant",
                "ip_address": "20.190.159.0",
                "domain": "corp.onmicrosoft.com",
                "role": "Cloud Identity Provider & IAM Gateway",
                "isolation_status": "NOT_ISOLATED",
                "is_simulated": True,
            }
        ],
        "edr_events": [
            {
                "event_id": "EDR-5001",
                "event_type": "authentication",
                "host": "IDP-CLOUD-AZURE",
                "user": "c_exec@corp.com",
                "process_name": "AzureAD_SignIn",
                "parent_process": "None",
                "command_line": "None",
                "timestamp": "2026-11-28T08:00:10Z",
                "severity": "LOW",
                "source": "MOCK_EDR",
                "is_simulated": True,
                "technique_id": "T1078.004",
                "details": {"client_app": "Browser", "ip": "198.51.100.12", "location": "New York, USA", "status": "Success"},
            },
            {
                "event_id": "EDR-5002",
                "event_type": "authentication",
                "host": "IDP-CLOUD-AZURE",
                "user": "c_exec@corp.com",
                "process_name": "AzureAD_SignIn",
                "parent_process": "None",
                "command_line": "None",
                "timestamp": "2026-11-28T08:14:35Z",
                "severity": "CRITICAL",
                "source": "MOCK_EDR",
                "is_simulated": True,
                "technique_id": "T1078.004",
                "details": {"client_app": "Azure CLI", "ip": "203.0.113.88", "location": "Bucharest, Romania", "status": "Success", "mfa_method": "FIDO2_Bypass"},
            },
        ],
        "siem_alerts": [
            {
                "alert_id": "SIEM-6001",
                "alert_name": "Impossible Travel Activity Detected",
                "category": "authentication_anomaly",
                "severity": "HIGH",
                "host": "IDP-CLOUD-AZURE",
                "user": "c_exec@corp.com",
                "description": "User account signed in from New York, USA and Bucharest, Romania within 14 minutes, exceeding travel velocity limits.",
                "timestamp": "2026-11-28T08:15:00Z",
                "source": "MOCK_SIEM",
                "is_simulated": True,
                "correlation_id": "CORR-IAM-01",
                "technique_id": "T1078.004",
            },
            {
                "alert_id": "SIEM-6002",
                "alert_name": "Multiple Password Spraying Failures",
                "category": "authentication_anomaly",
                "severity": "MEDIUM",
                "host": "IDP-CLOUD-AZURE",
                "user": "c_exec@corp.com",
                "description": "50+ failed authentication attempts recorded against multiple corporate email addresses within 5 minutes.",
                "timestamp": "2026-11-28T07:55:00Z",
                "source": "MOCK_SIEM",
                "is_simulated": True,
                "correlation_id": "CORR-IAM-01",
                "technique_id": "T1110.003",
            },
        ],
    },
}


from pydantic import BaseModel, Field

class SecurityScenario(BaseModel):
    scenario_id: str
    name: str = ""
    title: str = ""
    category: str = "general"
    severity: str = "HIGH"
    description: str = ""
    narrative: Optional[str] = None
    primary_host: str = ""
    primary_user: str = ""
    relevant_attack_ids: List[str] = Field(default_factory=list)
    attack_technique_ids: List[str] = Field(default_factory=list)
    target_hosts: List[str] = Field(default_factory=list)
    target_users: List[str] = Field(default_factory=list)
    assets: List[Dict[str, Any]] = Field(default_factory=list)
    edr_events: List[Dict[str, Any]] = Field(default_factory=list)
    siem_alerts: List[Dict[str, Any]] = Field(default_factory=list)
    is_simulated: bool = True


def list_scenarios() -> List[Dict[str, Any]]:
    """Returns a high-level summary of all available synthetic test scenarios."""
    summaries = []
    for s_id, s_data in SCENARIOS.items():
        hosts = [a.get("host") for a in s_data.get("assets", []) if a.get("host")] or [s_data.get("primary_host", "")]
        users = [s_data.get("primary_user", "")]
        summaries.append({
            "scenario_id": s_id,
            "name": s_data.get("title", s_id),
            "title": s_data.get("title", s_id),
            "category": s_data["category"],
            "severity": s_data["severity"],
            "description": s_data["description"],
            "primary_host": s_data["primary_host"],
            "target_hosts": hosts,
            "primary_user": s_data["primary_user"],
            "target_users": users,
            "relevant_attack_ids": s_data["relevant_attack_ids"],
            "attack_technique_ids": s_data["relevant_attack_ids"],
            "edr_events_count": len(s_data.get("edr_events", [])),
            "siem_alerts_count": len(s_data.get("siem_alerts", [])),
            "is_simulated": True,
        })
    return summaries


def get_scenario(scenario_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves full details and synthetic events for a specific scenario."""
    if not scenario_id:
        return None
    s = SCENARIOS.get(scenario_id.strip().lower())
    if s:
        s_copy = dict(s)
        s_copy["name"] = s_copy.get("name") or s_copy.get("title") or scenario_id
        s_copy["title"] = s_copy.get("title") or s_copy.get("name") or scenario_id
        s_copy["narrative"] = s_copy.get("narrative") or s_copy.get("description")
        s_copy["target_hosts"] = s_copy.get("target_hosts") or [a.get("host") for a in s_copy.get("assets", []) if a.get("host")] or [s_copy.get("primary_host", "")]
        s_copy["target_users"] = s_copy.get("target_users") or [s_copy.get("primary_user", "")]
        s_copy["attack_technique_ids"] = s_copy.get("relevant_attack_ids", [])
        return s_copy
    return None


def get_all_edr_events() -> List[Dict[str, Any]]:
    """Aggregates all synthetic EDR events across all scenarios."""
    events = []
    for s in SCENARIOS.values():
        events.extend(s.get("edr_events", []))
    return list(events)


def get_all_siem_alerts() -> List[Dict[str, Any]]:
    """Aggregates all synthetic SIEM alerts across all scenarios."""
    alerts = []
    for s in SCENARIOS.values():
        alerts.extend(s.get("siem_alerts", []))
    return list(alerts)


def get_all_assets() -> List[Dict[str, Any]]:
    """Aggregates all synthetic assets across all scenarios."""
    seen_hosts = set()
    assets = []
    for s in SCENARIOS.values():
        for a in s.get("assets", []):
            h = a.get("host")
            if h and h not in seen_hosts:
                seen_hosts.add(h)
                assets.append(dict(a))
    return assets


def get_asset_by_host(host_name: str) -> Optional[Dict[str, Any]]:
    """Retrieves asset record for a specific host, matching exact or substring."""
    if not host_name:
        return None
    h_clean = host_name.strip().upper()
    assets = get_all_assets()
    for a in assets:
        if a.get("host", "").upper() == h_clean:
            return dict(a)
    for a in assets:
        if h_clean in a.get("host", "").upper() or a.get("host", "").upper() in h_clean:
            return dict(a)
    return None


# Exported aliases for API consistency
MOCK_SECURITY_SCENARIOS = SCENARIOS
get_scenario_by_id = get_scenario
list_scenario_summaries = list_scenarios
get_asset_by_id = get_asset_by_host

