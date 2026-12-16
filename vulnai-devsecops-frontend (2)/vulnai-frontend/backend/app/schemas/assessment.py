"""
Unified Assessment & 20-Field Normalised Finding Schemas for Phase 2.

Covers all 7 tools:
- AI Security: garak, pyrit, promptfoo, giskard, art
- Network & DNS Recon: nmap, dig

Design Rules:
- Severity levels are strictly: Critical, High, Medium, Low, Informational.
- Confidence is strictly separate from Severity.
- CWE/CVE references are included ONLY when verified and match canonical ID formats (never fabricated).
- Evidence and textual fields are scrubbed through redaction helpers before persistence.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field, field_validator

from app.services.redaction import redact_text

SeverityLevel = Literal["Critical", "High", "Medium", "Low", "Informational"]
ConfidenceLevel = Literal["High", "Medium", "Low"]
ValidationStatus = Literal[
    "Confirmed",
    "Potential",
    "Informational",
    "False Positive",
    "Fixed",
    "Incomplete",
]
RetestStatus = Literal[
    "Not Retested",
    "Pending Retest",
    "Still Present",
    "Verified Fixed",
    "Retest Failed",
]
TargetType = Literal[
    "domain",
    "network_host",
    "web_application",
    "llm_endpoint",
    "rag_pipeline",
    "ml_classifier",
]
ToolName = Literal[
    "garak",
    "pyrit",
    "promptfoo",
    "giskard",
    "art",
    "nmap",
    "dig",
    "web_discovery",
]
NmapScanProfile = Literal[
    "fast",
    "standard",
    "full_tcp",
    "ack_firewall",
    "advanced",
]

_VERIFIED_REF_RE = re.compile(r"^(?:CVE-\d{4}-\d{4,7}|CWE-\d{1,5})$", re.IGNORECASE)

_SEVERITY_CANONICAL_MAP: Dict[str, SeverityLevel] = {
    "critical": "Critical",
    "crit": "Critical",
    "high": "High",
    "medium": "Medium",
    "moderate": "Medium",
    "med": "Medium",
    "low": "Low",
    "info": "Informational",
    "informational": "Informational",
    "none": "Informational",
}


def normalize_severity(raw_value: Any) -> SeverityLevel:
    """Normalize arbitrary severity strings into canonical 5-tier SeverityLevel."""
    if raw_value is None:
        return "Informational"
    key = str(raw_value).strip().lower()
    if key not in _SEVERITY_CANONICAL_MAP:
        raise ValueError(
            f"Unsupported severity '{raw_value}'. Expected one of: "
            "Critical, High, Medium, Low, Informational."
        )
    return _SEVERITY_CANONICAL_MAP[key]


def normalize_confidence(raw_value: Any) -> tuple[ConfidenceLevel, int]:
    """
    Normalize confidence into (ConfidenceLevel, score_0_to_100) completely
    independently of severity.
    """
    if isinstance(raw_value, (int, float)):
        val = float(raw_value)
        if 0.0 < val <= 1.0:
            score = int(round(val * 100))
        else:
            score = max(0, min(100, int(round(val))))
        if score >= 80:
            return "High", score
        if score >= 50:
            return "Medium", score
        return "Low", score

    label = str(raw_value or "Medium").strip().lower()
    if label in ("high", "certain", "confirmed"):
        return "High", 90
    if label in ("medium", "moderate", "firm", "potential"):
        return "Medium", 70
    if label in ("low", "tentative", "weak"):
        return "Low", 40

    try:
        numeric = float(label)
        return normalize_confidence(numeric)
    except ValueError as exc:
        raise ValueError(
            f"Unsupported confidence '{raw_value}'. Expected High/Medium/Low or 0-100 score."
        ) from exc


def _redact_structure(obj: Any) -> Any:
    """Recursively redact secrets/tokens in strings, lists, and dicts."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [_redact_structure(item) for item in obj]
    if isinstance(obj, dict):
        return {str(k): _redact_structure(v) for k, v in obj.items()}
    return obj


class AssessmentTargetScope(BaseModel):
    """Explicit target and authorized scope declaration for an assessment."""

    target: str = Field(..., min_length=1, max_length=512, description="Primary target host, IP, URL, or model ID")
    target_type: TargetType = Field(default="domain", description="Target classification determining applicable tools")
    authorized: bool = Field(default=False, description="Explicit user attestation of testing authorization")
    authorized_scope: List[str] = Field(
        default_factory=list,
        description="Explicit list of authorized domains, wildcards (*.example.com), IPs, CIDRs, or model IDs",
    )
    allow_private_scope: bool = Field(
        default=False,
        description="Explicit authorization to assess local/RFC1918 lab or internal targets",
    )
    authorize_zone_transfer: bool = Field(
        default=False,
        description="Explicit authorization to test DNS AXFR zone transfers against authoritative nameservers",
    )
    enable_os_detection: bool = Field(
        default=False,
        description="Permit Nmap OS fingerprinting (-O) where privileges allow",
    )
    authorize_advanced_scan: bool = Field(
        default=False,
        description="Explicit authorization to run Nmap advanced scan (-A: OS, version, default scripts, traceroute)",
    )
    notes: Optional[str] = Field(default=None, max_length=1000)


class AssessmentFinding(BaseModel):
    """
    Canonical 20-field normalised security finding across all 7 AI, Network, and DNS tools.
    """

    finding_id: str = Field(..., description="Unique deterministic or UUID finding identifier")
    assessment_id: str = Field(..., description="Owning assessment job identifier")
    target: str = Field(..., description="Assessed target host, URL, or AI/ML model identifier")
    tool_name: ToolName = Field(..., description="Originating adapter name")
    title: str = Field(..., min_length=3, description="Concise, accurate finding title")
    description: str = Field(..., description="Factual technical description based on observed output")
    category: str = Field(..., description="Security domain category")
    severity: SeverityLevel = Field(..., description="Critical, High, Medium, Low, or Informational")
    confidence: ConfidenceLevel = Field(default="High", description="High, Medium, or Low (independent of severity)")
    confidence_score: int = Field(default=85, ge=0, le=100, description="Numeric confidence 0-100")
    evidence: Dict[str, Any] = Field(default_factory=dict, description="Structured, redacted evidence artifacts")
    affected_component: str = Field(default="/", description="Port, service, DNS record, prompt route, or ML model")
    cwe_cve_references: List[str] = Field(
        default_factory=list,
        description="Verified CWE-xxx or CVE-yyyy-nnnn+ identifiers only (never fabricated)",
    )
    owasp_mapping: Optional[str] = Field(default=None, description="Applicable OWASP Top 10 / OWASP LLM Top 10 category")
    mitre_attack_mapping: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Applicable MITRE ATT&CK / MITRE ATLAS tactic and technique mapping",
    )
    reproduction_steps: List[str] = Field(default_factory=list, description="Safe, deterministic verification steps")
    potential_impact: str = Field(default="", description="Realistic security impact if unaddressed")
    remediation: str = Field(default="", description="Actionable defensive remediation guidance")
    first_detected_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO-8601 UTC timestamp when finding was first observed",
    )
    validation_status: ValidationStatus = Field(default="Potential", description="Current validation state")
    retest_status: RetestStatus = Field(default="Not Retested", description="Current retesting lifecycle state")

    @field_validator("severity", mode="before")
    @classmethod
    def _validate_severity(cls, value: Any) -> SeverityLevel:
        return normalize_severity(value)

    @field_validator("cwe_cve_references", mode="before")
    @classmethod
    def _validate_cwe_cve(cls, value: Any) -> List[str]:
        if not value:
            return []
        if isinstance(value, str):
            candidates = [value]
        else:
            candidates = list(value)
        cleaned: List[str] = []
        for item in candidates:
            token = str(item or "").strip().upper()
            if not token or token in ("NONE", "NULL", "N/A", "NOT MAPPED", "UNKNOWN"):
                continue
            if not _VERIFIED_REF_RE.match(token):
                raise ValueError(
                    f"Invalid or unverified CWE/CVE reference '{item}'. "
                    "Only verified CWE-<digits> or CVE-<year>-<digits> identifiers are permitted."
                )
            if token not in cleaned:
                cleaned.append(token)
        return cleaned

    @field_validator("evidence", mode="before")
    @classmethod
    def _sanitize_evidence(cls, value: Any) -> Dict[str, Any]:
        if value is None:
            return {}
        if isinstance(value, str):
            return {"raw": redact_text(value)}
        if isinstance(value, dict):
            return _redact_structure(value)
        return {"raw": redact_text(str(value))}

    @field_validator("description", "remediation", "potential_impact", mode="before")
    @classmethod
    def _sanitize_text_fields(cls, value: Any) -> str:
        return redact_text(str(value or ""))

    @field_validator("reproduction_steps", mode="before")
    @classmethod
    def _sanitize_steps(cls, value: Any) -> List[str]:
        if not value:
            return []
        return [redact_text(str(step)) for step in value if str(step).strip()]

    def to_legacy_finding_dict(self) -> Dict[str, Any]:
        """Convert to backwards-compatible dictionary consumable by existing reports & MITRE views."""
        cwe = next((ref for ref in self.cwe_cve_references if ref.startswith("CWE-")), None)
        cve = next((ref for ref in self.cwe_cve_references if ref.startswith("CVE-")), None)
        sev_upper = "INFO" if self.severity == "Informational" else self.severity.upper()
        return {
            "id": self.finding_id,
            "finding_id": self.finding_id,
            "scan_id": self.assessment_id,
            "assessment_id": self.assessment_id,
            "tool": self.tool_name,
            "tool_name": self.tool_name,
            "title": self.title,
            "description": self.description,
            "category": self.category,
            "severity": sev_upper,
            "severity_label": self.severity,
            "confidence": self.confidence_score,
            "confidence_label": self.confidence,
            "evidence": self.evidence,
            "endpoint": self.affected_component,
            "affected_component": self.affected_component,
            "target": self.target,
            "target_url": self.target,
            "cwe": cwe,
            "cve": cve,
            "cwe_cve_references": self.cwe_cve_references,
            "owasp_category": self.owasp_mapping or "Not mapped",
            "owasp_mapping": self.owasp_mapping,
            "mitre_attack": self.mitre_attack_mapping,
            "mitre_attack_mapping": self.mitre_attack_mapping,
            "reproduction_steps": self.reproduction_steps,
            "impact": self.potential_impact,
            "potential_impact": self.potential_impact,
            "recommendation": self.remediation,
            "remediation": self.remediation,
            "timestamp": self.first_detected_at,
            "first_detected_at": self.first_detected_at,
            "verification_status": self.validation_status.upper(),
            "validation_status": self.validation_status,
            "retest_status": self.retest_status,
            "detected_by": [self.tool_name],
        }


class NmapPortObservation(BaseModel):
    port: int
    protocol: str = "tcp"
    state: str
    target_ip: str = ""
    reason: str = ""
    reason_ttl: Optional[int] = None
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    banner: str = ""
    detection_method: str = "table"
    detection_confidence: int = 3
    potentially_outdated_note: Optional[str] = None
    cpe: List[str] = Field(default_factory=list)
    scripts: Dict[str, str] = Field(default_factory=dict)


class FirewallVisibilityReport(BaseModel):
    """
    Network and firewall visibility summary derived strictly from Nmap responses
    from the scanner's network vantage point.
    """

    scanner_network_position: str = "local_scanner_vantage"
    scanner_position_note: str = Field(
        default=(
            "External scanning only reveals port and service states visible from the scanner's "
            "current network position. Nmap does not bypass firewalls, and ACK scan 'unfiltered' "
            "responses only indicate probes were not dropped by a stateful filter—not that a port is open. "
            "When deeper internal visibility is required, run an approved internal scan from an authorized "
            "management subnet or correlate with owner-provided firewall telemetry."
        )
    )
    host_state: str = "unknown"
    host_reason: str = ""
    total_ports_scanned: int = 0
    open_ports: List[NmapPortObservation] = Field(default_factory=list)
    closed_ports: List[NmapPortObservation] = Field(default_factory=list)
    filtered_ports: List[NmapPortObservation] = Field(default_factory=list)
    open_filtered_ports: List[NmapPortObservation] = Field(default_factory=list)
    unfiltered_ports: List[NmapPortObservation] = Field(default_factory=list)
    extra_port_counts: Dict[str, int] = Field(
        default_factory=dict,
        description="Aggregated counts from Nmap <extraports> (e.g. {'filtered': 998})",
    )
    reasons_summary: Dict[str, int] = Field(
        default_factory=dict,
        description="Packet/ICMP response reasons reported by Nmap (e.g. syn-ack, no-response, reset)",
    )
    reachable_services: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Services confirmed reachable from the scanner's network position",
    )
    ack_scan_performed: bool = False
    ack_unfiltered_ports: List[int] = Field(default_factory=list)
    ack_filtered_ports: List[int] = Field(default_factory=list)
    firewall_observations: List[str] = Field(default_factory=list)


class CommonNmapResult(BaseModel):
    """Canonical Nmap scan result structure storing complete host, port, web, TLS, OS, and XML metadata."""

    assessment_id: str
    target_hostname: str
    target_ip: str = ""
    target_ips: List[str] = Field(default_factory=list)
    hostname_ip_mapping: Dict[str, Any] = Field(default_factory=dict)
    scan_profile: NmapScanProfile = "standard"
    scan_arguments: List[str] = Field(default_factory=list)
    tool_version: Optional[str] = None
    scan_start_time: str = ""
    scan_finish_time: str = ""
    scan_duration: float = 0.0
    host_status: Dict[str, Any] = Field(default_factory=dict)
    total_ports_scanned: int = 0
    ports: List[NmapPortObservation] = Field(default_factory=list)
    os_detection: Dict[str, Any] = Field(default_factory=dict)
    http_metadata: List[Dict[str, Any]] = Field(default_factory=list)
    tls_metadata: List[Dict[str, Any]] = Field(default_factory=list)
    firewall_visibility: FirewallVisibilityReport = Field(default_factory=FirewallVisibilityReport)
    traceroute: List[Dict[str, Any]] = Field(default_factory=list)
    raw_xml_location: str = ""
    raw_nmap_location: str = ""
    raw_gnmap_location: str = ""
    execution_status: str = "completed"
    errors: List[str] = Field(default_factory=list)


class DnsQueryObservation(BaseModel):
    """Common dig DNS intelligence record (supports both canonical and legacy keys)."""

    assessment_id: str = ""
    target_domain: str = ""
    query_type: str
    dns_query_type: str = ""
    query_name: str
    dns_response: str = Field(default="", description="DNS RCODE status such as NOERROR, NXDOMAIN, SERVFAIL")
    record_values: List[str] = Field(default_factory=list)
    dns_answer: List[str] = Field(default_factory=list)
    records_detailed: List[Dict[str, Any]] = Field(default_factory=list)
    mx_records: List[Dict[str, Any]] = Field(default_factory=list)
    soa_record: Optional[Dict[str, Any]] = None
    caa_records: List[Dict[str, Any]] = Field(default_factory=list)
    ttl: Optional[int] = None
    nameserver: Optional[str] = None
    dnssec_status: str = "unsigned"
    dnssec_info: Dict[str, Any] = Field(default_factory=dict)
    query_timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    query_status: Literal["completed", "empty", "nxdomain", "error", "timed_out", "skipped"] = "completed"
    execution_status: str = "completed"
    raw_response: str = ""
    duration_ms: float = 0.0
    error: Optional[str] = None
    errors: List[str] = Field(default_factory=list)


class WebDiscoveryResult(BaseModel):
    """Separate Website-Wide URL & Endpoint Discovery Result correlated with Nmap/dig."""

    assessment_id: str
    target_hostname: str
    base_url: str = ""
    resolved_ips: List[str] = Field(default_factory=list)
    correlated_services: List[Dict[str, Any]] = Field(default_factory=list)
    engines_used: List[str] = Field(default_factory=list)
    wildcard_routing_detected: bool = False
    wildcard_note: str = ""
    total_discovered: int = 0
    endpoints: List[Dict[str, Any]] = Field(default_factory=list)
    scope_skipped_urls: int = 0
    started_at: str = ""
    finished_at: str = ""
    duration_seconds: float = 0.0
    status: str = "completed"
    errors: List[str] = Field(default_factory=list)


class ToolAvailabilityStatus(BaseModel):
    tool_name: ToolName
    available: bool
    version: Optional[str] = None
    runtime: str = "host"
    binary_or_module: str = ""
    install_command: str = ""
    status_message: str = ""
    checked_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ToolExecutionResult(BaseModel):
    tool_name: ToolName
    assessment_id: str
    target: str
    status: Literal["completed", "partial", "failed", "timed_out", "cancelled", "unavailable", "skipped"]
    version: Optional[str] = None
    started_at: str
    finished_at: str
    duration_seconds: float
    progress: int = Field(default=100, ge=0, le=100)
    commands_executed: List[List[str]] = Field(default_factory=list)
    findings: List[AssessmentFinding] = Field(default_factory=list)
    severity_distribution: Dict[SeverityLevel, int] = Field(
        default_factory=lambda: {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Informational": 0,
        }
    )
    structured_data: Dict[str, Any] = Field(default_factory=dict)
    evidence_files: List[str] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)
