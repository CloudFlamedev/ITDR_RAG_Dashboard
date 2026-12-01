"""
Evidence Normalization Service.

Normalizes heterogeneous intelligence and telemetry into a unified, explainable schema:
- MITRE ATT&CK reference knowledge (descriptive techniques & procedures)
- MITRE D3FEND defensive countermeasures (defensive mechanisms & mitigations)
- Mock EDR endpoint telemetry (simulated process, network, and memory activity)
- Mock SIEM security alerts (simulated detection rules and correlation events)

KEY DISTINCTIONS & PRESERVATION GUARANTEES:
1. MITRE references describe known attack techniques and defensive methods (`is_simulated: False`).
2. Mock EDR & SIEM records simulate observed enterprise activity (`is_simulated: True`).
3. Distinct events are NEVER merged simply because they share a hostname or user.
4. Exact event IDs, timestamps, and source references are strictly preserved.
"""

from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field


class NormalizedEvidenceSchema(BaseModel):
    """Unified schema representing normalized evidence across MITRE, EDR, and SIEM sources."""
    evidence_id: str = Field(..., description="Unique normalized evidence identifier")
    evidence_type: str = Field(
        ...,
        description="Type of evidence: technique, countermeasure, endpoint_event, security_alert",
    )
    source: str = Field(
        ...,
        description="Authoritative source: MITRE_ATTACK, MITRE_D3FEND, MOCK_EDR, MOCK_SIEM",
    )
    source_reference: str = Field(..., description="Primary external or native source reference key")
    provenance: Optional[str] = Field(default=None, description="Detailed provenance indicator")
    raw_event_id: Optional[str] = Field(default=None, description="Original raw event identifier")
    technique_id: Optional[str] = Field(default=None, description="Primary MITRE ATT&CK technique ID")
    d3fend_id: Optional[str] = Field(default=None, description="Primary MITRE D3FEND countermeasure ID")
    timestamp: Optional[str] = Field(default=None, description="ISO 8601 UTC timestamp if available")
    host: Optional[str] = Field(default=None, description="Affected host or resource if applicable")
    user: Optional[str] = Field(default=None, description="Attributed account or user if applicable")
    description: str = Field(..., description="Verbatim or summarized analytical description")
    confidence: float = Field(default=0.8, description="Assessed confidence score [0.0, 1.0]")
    technique_ids: List[str] = Field(default_factory=list, description="Related MITRE ATT&CK technique IDs")
    correlation_id: Optional[str] = Field(default=None, description="Optional correlation identifier linking related events")
    is_simulated: bool = Field(..., description="True if evidence represents simulated/synthetic telemetry")
    raw_data: Dict[str, Any] = Field(default_factory=dict, description="Preserved underlying source payload")

    @property
    def source_system(self) -> str:
        return self.source

    @property
    def confidence_score(self) -> float:
        return self.confidence


class EvidenceNormalizer:
    """
    Normalizes diverse security knowledge artifacts and telemetry streams
    into canonical, observable evidence objects.
    """

    @staticmethod
    def normalize_attack_candidate(cand: Dict[str, Any]) -> NormalizedEvidenceSchema:
        """Normalizes a retrieved MITRE ATT&CK candidate technique."""
        tid = cand.get("technique_id", "T0000")
        name = cand.get("name", "Unknown Technique")
        desc = cand.get("description") or f"MITRE ATT&CK Technique {tid} ({name})"
        sim_score = float(cand.get("similarity_score") or cand.get("score") or 0.8)
        url = cand.get("url") or f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}"

        return NormalizedEvidenceSchema(
            evidence_id=f"att-tech-{tid}",
            evidence_type="technique",
            source="MITRE_ATTACK",
            source_reference=url,
            provenance="MITRE ATT&CK Knowledge Base",
            raw_event_id=f"att-tech-{tid}",
            technique_id=tid,
            timestamp=None,
            host=None,
            user=None,
            description=f"{tid} - {name}: {desc}",
            confidence=max(0.0, min(1.0, sim_score)),
            technique_ids=[tid],
            is_simulated=False,
            raw_data=dict(cand),
        )

    @staticmethod
    def normalize_d3fend_countermeasure(d3f: Dict[str, Any]) -> NormalizedEvidenceSchema:
        """Normalizes a retrieved MITRE D3FEND defensive countermeasure."""
        did = d3f.get("d3fend_id", "D3-UNKNOWN")
        name = d3f.get("name", "Defensive Countermeasure")
        definition = d3f.get("definition") or d3f.get("description") or f"D3FEND Countermeasure {did}"
        url = d3f.get("url") or f"https://d3fend.mitre.org/technique/{did}"

        return NormalizedEvidenceSchema(
            evidence_id=f"d3f-tech-{did}",
            evidence_type="countermeasure",
            source="MITRE_D3FEND",
            source_reference=url,
            provenance="MITRE D3FEND Ontology",
            raw_event_id=f"d3f-tech-{did}",
            d3fend_id=did,
            timestamp=None,
            host=None,
            user=None,
            description=f"{did} - {name} ({d3f.get('relationship_type', 'mitigates')}): {definition}",
            confidence=0.85,
            technique_ids=[],
            is_simulated=False,
            raw_data=dict(d3f),
        )

    @staticmethod
    def normalize_edr_event(event: Dict[str, Any]) -> NormalizedEvidenceSchema:
        """Normalizes a simulated EDR endpoint event."""
        eid = event.get("event_id", "EDR-UNKNOWN")
        host = event.get("host", "UNKNOWN-HOST")
        user = event.get("user", "UNKNOWN-USER")
        event_type = event.get("event_type", "endpoint_event")
        cmd = event.get("command_line") or event.get("process_name") or "Unspecified process activity"
        desc = f"Simulated EDR {event_type} on {host} by {user}: {cmd}"
        ts = event.get("timestamp")

        # Map severity to confidence indicator
        sev_map = {"CRITICAL": 0.95, "HIGH": 0.85, "MEDIUM": 0.70, "LOW": 0.50}
        confidence = sev_map.get(str(event.get("severity")).upper(), 0.75)

        tids = [event["technique_id"]] if event.get("technique_id") else []
        corr_id = event.get("correlation_id") or (event.get("details", {}) or {}).get("correlation_id")

        return NormalizedEvidenceSchema(
            evidence_id=f"edr-event-{eid}",
            evidence_type="endpoint_event",
            source="MOCK_EDR",
            source_reference=eid,
            provenance="Simulated EDR Endpoint Telemetry",
            raw_event_id=eid,
            technique_id=event.get("technique_id"),
            timestamp=ts,
            host=host,
            user=user,
            description=desc,
            confidence=confidence,
            technique_ids=tids,
            correlation_id=corr_id,
            is_simulated=True,
            raw_data=dict(event),
        )

    @staticmethod
    def normalize_siem_alert(alert: Dict[str, Any]) -> NormalizedEvidenceSchema:
        """Normalizes a simulated SIEM security alert."""
        aid = alert.get("alert_id", "SIEM-UNKNOWN")
        name = alert.get("alert_name", "Security Alert")
        host = alert.get("host", "UNKNOWN-HOST")
        user = alert.get("user", "UNKNOWN-USER")
        desc = alert.get("description") or f"Simulated SIEM alert '{name}' on {host}"
        ts = alert.get("timestamp")

        sev_map = {"CRITICAL": 0.95, "HIGH": 0.85, "MEDIUM": 0.70, "LOW": 0.50}
        confidence = sev_map.get(str(alert.get("severity")).upper(), 0.80)

        tids = [alert["technique_id"]] if alert.get("technique_id") else []
        corr_id = alert.get("correlation_id") or (alert.get("details", {}) or {}).get("correlation_id")

        return NormalizedEvidenceSchema(
            evidence_id=f"siem-alert-{aid}",
            evidence_type="security_alert",
            source="MOCK_SIEM",
            source_reference=aid,
            provenance="Simulated SIEM Security Alerts",
            raw_event_id=aid,
            technique_id=alert.get("technique_id"),
            timestamp=ts,
            host=host,
            user=user,
            description=f"SIEM Alert '{name}' [{alert.get('category')}]: {desc}",
            confidence=confidence,
            technique_ids=tids,
            correlation_id=corr_id,
            is_simulated=True,
            raw_data=dict(alert),
        )

    @classmethod
    def normalize_collection(
        cls,
        attack_candidates: Optional[List[Dict[str, Any]]] = None,
        candidate_techniques: Optional[List[Dict[str, Any]]] = None,
        d3fend_countermeasures: Optional[List[Dict[str, Any]]] = None,
        edr_events: Optional[List[Dict[str, Any]]] = None,
        siem_alerts: Optional[List[Dict[str, Any]]] = None,
    ) -> List[NormalizedEvidenceSchema]:
        """
        Normalizes a comprehensive collection of diverse evidence sources.
        Preserves individual event identity; never merges discrete records.
        """
        normalized: List[NormalizedEvidenceSchema] = []

        cands = attack_candidates if attack_candidates is not None else candidate_techniques
        if cands:
            for c in cands:
                if isinstance(c, dict):
                    normalized.append(cls.normalize_attack_candidate(c))

        if d3fend_countermeasures:
            for d in d3fend_countermeasures:
                if isinstance(d, dict):
                    normalized.append(cls.normalize_d3fend_countermeasure(d))

        if edr_events:
            for e in edr_events:
                if isinstance(e, dict):
                    normalized.append(cls.normalize_edr_event(e))

        if siem_alerts:
            for a in siem_alerts:
                if isinstance(a, dict):
                    normalized.append(cls.normalize_siem_alert(a))

        return normalized

    @staticmethod
    def correlate_by_host(items: List[NormalizedEvidenceSchema]) -> Dict[str, List[NormalizedEvidenceSchema]]:
        """Groups evidence items by host (case-insensitive key, preserving original evidence records)."""
        grouped: Dict[str, List[NormalizedEvidenceSchema]] = {}
        for item in items:
            if item.host:
                h_key = item.host.strip().upper()
                grouped.setdefault(h_key, []).append(item)
        return grouped

    @staticmethod
    def correlate_by_user(items: List[NormalizedEvidenceSchema]) -> Dict[str, List[NormalizedEvidenceSchema]]:
        """Groups evidence items by user account (case-insensitive key, preserving original records)."""
        grouped: Dict[str, List[NormalizedEvidenceSchema]] = {}
        for item in items:
            if item.user:
                u_key = item.user.strip().lower()
                grouped.setdefault(u_key, []).append(item)
        return grouped

    @staticmethod
    def correlate_by_technique(items: List[NormalizedEvidenceSchema]) -> Dict[str, List[NormalizedEvidenceSchema]]:
        """Groups evidence items by associated ATT&CK technique IDs."""
        grouped: Dict[str, List[NormalizedEvidenceSchema]] = {}
        for item in items:
            tids = set()
            if item.technique_id:
                tids.add(item.technique_id.strip().upper())
            for tid in item.technique_ids:
                if tid:
                    tids.add(tid.strip().upper())
            for tid in tids:
                grouped.setdefault(tid, []).append(item)
        return grouped

    @staticmethod
    def correlate_by_correlation_id(items: List[NormalizedEvidenceSchema]) -> Dict[str, List[NormalizedEvidenceSchema]]:
        """Groups evidence items by correlation_id where applicable."""
        grouped: Dict[str, List[NormalizedEvidenceSchema]] = {}
        for item in items:
            if item.correlation_id:
                cid = item.correlation_id.strip().upper()
                grouped.setdefault(cid, []).append(item)
        return grouped

    @staticmethod
    def sort_chronologically(
        items: List[NormalizedEvidenceSchema], reverse: bool = False
    ) -> List[NormalizedEvidenceSchema]:
        """
        Sorts evidence items chronologically by ISO 8601 timestamp.
        Items without a timestamp are placed at the end while preserving their relative order.
        """
        with_ts = [it for it in items if it.timestamp]
        without_ts = [it for it in items if not it.timestamp]

        # Use string ISO 8601 comparison which orders properly for UTC format
        sorted_ts = sorted(with_ts, key=lambda x: str(x.timestamp), reverse=reverse)
        return sorted_ts + without_ts if not reverse else sorted_ts + without_ts

    @staticmethod
    def deduplicate_events(items: List[NormalizedEvidenceSchema]) -> List[NormalizedEvidenceSchema]:
        """
        Deduplicates evidence objects by exact unique key (source, raw_event_id or evidence_id).
        Guarantees that distinct events sharing host/user are NEVER merged or dropped.
        """
        seen = set()
        deduped: List[NormalizedEvidenceSchema] = []
        for item in items:
            key = (item.source, item.raw_event_id or item.evidence_id)
            if key not in seen:
                seen.add(key)
                deduped.append(item)
        return deduped

    @classmethod
    def build_correlation_summaries(
        cls,
        items: List[NormalizedEvidenceSchema],
    ) -> List[Dict[str, Any]]:
        """
        Constructs high-level correlation summaries linking simulated EDR events,
        SIEM alerts, and MITRE ATT&CK techniques by host, user, correlation_id, and technique.
        """
        summaries: List[Dict[str, Any]] = []

        # 1. Group by correlation_id if any alerts/events have one
        corr_id_groups = cls.correlate_by_correlation_id(items)
        for cid, group in corr_id_groups.items():
            edr_ids = [it.raw_event_id or it.evidence_id for it in group if it.source == "MOCK_EDR"]
            siem_ids = [it.raw_event_id or it.evidence_id for it in group if it.source == "MOCK_SIEM"]
            tech_ids = sorted(list({t for it in group for t in it.technique_ids if t}))
            summaries.append({
                "correlation_id": cid,
                "correlation_type": "correlation_id",
                "entity_value": cid,
                "associated_edr_event_ids": edr_ids,
                "associated_siem_alert_ids": siem_ids,
                "associated_technique_ids": tech_ids,
                "summary": f"Campaign correlation group '{cid}' links {len(edr_ids)} EDR events and {len(siem_ids)} SIEM alerts across techniques: {', '.join(tech_ids) if tech_ids else 'N/A'}.",
            })

        # 2. Group by host (for hosts with multiple events/alerts)
        host_groups = cls.correlate_by_host(items)
        for host, group in host_groups.items():
            edr_ids = [it.raw_event_id or it.evidence_id for it in group if it.source == "MOCK_EDR"]
            siem_ids = [it.raw_event_id or it.evidence_id for it in group if it.source == "MOCK_SIEM"]
            if edr_ids or siem_ids:
                tech_ids = sorted(list({t for it in group for t in it.technique_ids if t}))
                summaries.append({
                    "correlation_id": f"HOST-{host}",
                    "correlation_type": "host",
                    "entity_value": host,
                    "associated_edr_event_ids": edr_ids,
                    "associated_siem_alert_ids": siem_ids,
                    "associated_technique_ids": tech_ids,
                    "summary": f"Host '{host}' correlates {len(edr_ids)} endpoint events and {len(siem_ids)} security alerts.",
                })

        # 3. Group by user (for users with multiple events/alerts)
        user_groups = cls.correlate_by_user(items)
        for user, group in user_groups.items():
            edr_ids = [it.raw_event_id or it.evidence_id for it in group if it.source == "MOCK_EDR"]
            siem_ids = [it.raw_event_id or it.evidence_id for it in group if it.source == "MOCK_SIEM"]
            if edr_ids or siem_ids:
                tech_ids = sorted(list({t for it in group for t in it.technique_ids if t}))
                summaries.append({
                    "correlation_id": f"USER-{user.upper()}",
                    "correlation_type": "user",
                    "entity_value": user,
                    "associated_edr_event_ids": edr_ids,
                    "associated_siem_alert_ids": siem_ids,
                    "associated_technique_ids": tech_ids,
                    "summary": f"User account '{user}' correlates {len(edr_ids)} endpoint events and {len(siem_ids)} security alerts.",
                })

        # 4. Group by technique
        tech_groups = cls.correlate_by_technique(items)
        for tid, group in tech_groups.items():
            edr_ids = [it.raw_event_id or it.evidence_id for it in group if it.source == "MOCK_EDR"]
            siem_ids = [it.raw_event_id or it.evidence_id for it in group if it.source == "MOCK_SIEM"]
            if edr_ids and siem_ids:
                summaries.append({
                    "correlation_id": f"TECH-{tid}",
                    "correlation_type": "technique",
                    "entity_value": tid,
                    "associated_edr_event_ids": edr_ids,
                    "associated_siem_alert_ids": siem_ids,
                    "associated_technique_ids": [tid],
                    "summary": f"Technique '{tid}' bridges simulated EDR telemetry ({len(edr_ids)} events) and SIEM alerts ({len(siem_ids)} alerts).",
                })

        return summaries
