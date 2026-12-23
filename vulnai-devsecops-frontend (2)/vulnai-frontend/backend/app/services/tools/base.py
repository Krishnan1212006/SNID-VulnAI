"""
Base Modular Tool Adapter & Scope Authorization Guard for VulnAI Phase 2.

Security invariants:
- Never executes arbitrary shell commands or concatenates user input into shell strings.
- Enforces explicit user authorization, per-assessment authorized scope matching,
  optional global allowlist enforcement, cloud metadata blocking, and private-IP controls.
- Isolates evidence storage strictly under per-assessment directories with path-traversal guards.
- Redacts credentials/tokens before logging or persisting commands and outputs.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import re
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from app.core.config import settings
from app.core.paths import SCAN_RESULTS_ROOT
from app.schemas.assessment import (
    AssessmentFinding,
    AssessmentTargetScope,
    SeverityLevel,
    TargetType,
    ToolAvailabilityStatus,
    ToolExecutionResult,
    ToolName,
)
from app.services.redaction import redact_command, redact_text
from app.services.scanner_runtime import CommandResult, ScannerRuntime, decode_output, scanner_runtime

logger = logging.getLogger(__name__)

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$")
_DANGEROUS_CHARS_RE = re.compile(r"[;&|`$<>\\\r\n\x00]")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)

CLOUD_METADATA_HOSTS = {
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata",
}

PRIVATE_OR_LOOPBACK_NETS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


class ScopeAuthorizationError(ValueError):
    """Raised when a target fails authorization, allowlist, or input safety checks."""


class ToolInputValidationError(ValueError):
    """Raised when tool-specific configuration or target format is invalid."""


def extract_host_from_target(raw_target: str) -> str:
    """Extract clean hostname or IP literal from a domain, IP, or HTTP(S) URL."""
    cleaned = (raw_target or "").strip()
    if not cleaned:
        raise ToolInputValidationError("Target must not be empty.")
    if _DANGEROUS_CHARS_RE.search(cleaned):
        raise ScopeAuthorizationError("Target contains prohibited shell or control characters.")
    if cleaned.startswith("-"):
        raise ScopeAuthorizationError("Target must not start with '-' (CLI flag injection blocked).")

    if "://" in cleaned:
        parsed = urlsplit(cleaned)
        host = (parsed.hostname or "").strip().lower()
        if not host:
            raise ToolInputValidationError(f"Could not extract hostname from URL '{raw_target}'.")
        return host.rstrip(".")

    # Handle host:port for IPv4 or domain (leave IPv6 literals intact unless bracketed)
    if cleaned.startswith("[") and "]" in cleaned:
        return cleaned[1 : cleaned.index("]")].strip().lower()
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return str(ip_obj)
    except ValueError:
        pass

    host_part = cleaned.split("/", 1)[0].split(":", 1)[0].strip().lower().rstrip(".")
    if not host_part:
        raise ToolInputValidationError(f"Invalid target '{raw_target}'.")
    return host_part


def is_private_or_loopback_host(host: str) -> bool:
    """Return True if host is localhost or within RFC1918/loopback/link-local IP blocks."""
    lowered = host.strip().lower().rstrip(".")
    if lowered in ("localhost", "localhost.localdomain") or lowered.endswith(".localhost"):
        return True
    try:
        ip_obj = ipaddress.ip_address(lowered)
        return any(ip_obj in net for net in PRIVATE_OR_LOOPBACK_NETS)
    except ValueError:
        return False


def _matches_scope_pattern(raw_target: str, extracted_host: str, pattern: str) -> bool:
    """Check whether raw_target or extracted_host falls within a single scope pattern."""
    pat = (pattern or "").strip().lower().rstrip(".")
    if not pat:
        return False

    raw_norm = raw_target.strip().lower().rstrip("/")
    host_norm = extracted_host.strip().lower().rstrip(".")

    # Exact raw target match (useful for model identifiers like 'nids-rf-v1' or full endpoint URLs)
    if raw_norm == pat.rstrip("/"):
        return True

    # URL prefix match when pattern is a URL
    if "://" in pat:
        pat_parsed = urlsplit(pat)
        pat_host = (pat_parsed.hostname or "").lower().rstrip(".")
        if pat_host and host_norm == pat_host:
            if not pat_parsed.path or pat_parsed.path == "/":
                return True
            if raw_norm.startswith(pat.rstrip("/")):
                return True
        return False

    # Strip optional :port from pattern for host comparison
    pat_host_only = pat.split("/", 1)[0].split(":", 1)[0] if ":" in pat and "." in pat else pat

    if host_norm == pat_host_only:
        return True

    # Wildcard subdomain match: *.example.com covers api.example.com and example.com
    if pat_host_only.startswith("*."):
        base_domain = pat_host_only[2:]
        if base_domain and (host_norm == base_domain or host_norm.endswith(f".{base_domain}")):
            return True

    # CIDR subnet match
    if "/" in pat:
        try:
            network = ipaddress.ip_network(pat, strict=False)
            target_ip = ipaddress.ip_address(host_norm)
            return target_ip in network
        except ValueError:
            return False

    return False


class ScopeAuthorizationGuard:
    """Validates explicit authorization, scope boundaries, SSRF protections, and server allowlists."""

    @staticmethod
    def validate(scope: AssessmentTargetScope) -> str:
        """
        Validate target and scope rules.
        Returns normalized host/identifier string on success, or raises ScopeAuthorizationError.
        """
        if not scope.authorized:
            raise ScopeAuthorizationError(
                "Explicit authorization confirmation (authorized=True) is required before running any assessment."
            )

        raw_target = (scope.target or "").strip()
        if not raw_target:
            raise ScopeAuthorizationError("Assessment target cannot be empty.")
        if _DANGEROUS_CHARS_RE.search(raw_target):
            raise ScopeAuthorizationError("Target contains disallowed shell metacharacters or control bytes.")
        if raw_target.startswith("-"):
            raise ScopeAuthorizationError("Target cannot begin with '-' (argument injection blocked).")

        # For ML classifier model IDs without network hosts, validate clean identifier
        if scope.target_type == "ml_classifier" and "://" not in raw_target and "." not in raw_target:
            extracted_host = raw_target.lower()
        else:
            extracted_host = extract_host_from_target(raw_target)

        if extracted_host in CLOUD_METADATA_HOSTS:
            raise ScopeAuthorizationError(
                f"Target '{extracted_host}' is a restricted cloud metadata service and is strictly blocked."
            )

        # Require explicit non-empty authorized_scope matching the target
        cleaned_scopes = [s.strip() for s in scope.authorized_scope if s and s.strip()]
        if not cleaned_scopes:
            raise ScopeAuthorizationError(
                "An explicit 'authorized_scope' list must be provided and cannot be empty."
            )

        for entry in cleaned_scopes:
            if entry in ("*", "0.0.0.0/0", "::/0", "*.*"):
                raise ScopeAuthorizationError(
                    f"Unbounded wildcard scope '{entry}' is prohibited. Specify explicit domains, IPs, CIDRs, or model IDs."
                )

        if not any(_matches_scope_pattern(raw_target, extracted_host, pat) for pat in cleaned_scopes):
            raise ScopeAuthorizationError(
                f"Target '{raw_target}' falls outside the declared authorized scope: {cleaned_scopes}."
            )

        # Enforce server-wide allowlist if configured in environment settings
        global_allowlist_raw = (getattr(settings, "assessment_target_allowlist", "") or "").strip()
        if global_allowlist_raw:
            global_patterns = [p.strip() for p in global_allowlist_raw.split(",") if p.strip()]
            if global_patterns and not any(
                _matches_scope_pattern(raw_target, extracted_host, pat) for pat in global_patterns
            ):
                raise ScopeAuthorizationError(
                    f"Target '{raw_target}' is not permitted by the platform's configured ASSESSMENT_TARGET_ALLOWLIST."
                )

        # Enforce private / loopback IP restriction unless explicitly authorized
        if scope.target_type != "ml_classifier" and is_private_or_loopback_host(extracted_host):
            private_allowed = (
                scope.allow_private_scope
                or getattr(settings, "allow_private_targets", False)
                or getattr(settings, "lab_mode", False)
            )
            if not private_allowed:
                raise ScopeAuthorizationError(
                    f"Target '{extracted_host}' resolves to a private or loopback address. "
                    "Enable 'allow_private_scope' for authorized local/lab assessments."
                )

        return extracted_host


def build_finding_id(assessment_id: str, tool_name: str, slug: str) -> str:
    """Create a deterministic, collision-resistant finding ID scoped to an assessment."""
    digest = hashlib.sha256(f"{assessment_id}:{tool_name}:{slug}".encode("utf-8")).hexdigest()[:10].upper()
    return f"VULNAI-{tool_name.upper()}-{digest}"


def compute_severity_distribution(findings: Sequence[AssessmentFinding]) -> Dict[SeverityLevel, int]:
    dist: Dict[SeverityLevel, int] = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }
    for finding in findings:
        dist[finding.severity] = dist.get(finding.severity, 0) + 1
    return dist


class BaseToolAdapter(ABC):
    """
    Common contract for all 7 Phase 2 security assessment adapters:
    garak_service, pyrit_service, promptfoo_service, giskard_service,
    art_service, nmap_service, and dig_service.
    """

    tool_name: ToolName
    supported_target_types: Tuple[TargetType, ...] = ("domain",)
    default_timeout_seconds: int = 300

    def __init__(self, runtime: Optional[ScannerRuntime] = None) -> None:
        self.runtime = runtime or scanner_runtime

    def supports_target_type(self, target_type: TargetType) -> bool:
        return target_type in self.supported_target_types

    def get_evidence_dir(self, assessment_id: str) -> Path:
        """
        Return isolated evidence directory for (assessment_id, tool_name).
        Prevents directory traversal or cross-assessment access.
        """
        clean_id = (assessment_id or "").strip()
        if not _SAFE_ID_RE.match(clean_id):
            raise ValueError(
                f"Invalid assessment_id '{assessment_id}'. Only alphanumeric, '-', and '_' (2-64 chars) allowed."
            )
        base_dir = (SCAN_RESULTS_ROOT / "assessments").resolve()
        target_dir = (base_dir / clean_id / self.tool_name).resolve()
        if base_dir not in target_dir.parents:
            raise ValueError("Resolved evidence path escaped assessments root.")
        target_dir.mkdir(parents=True, exist_ok=True)
        return target_dir

    def write_evidence_file(self, assessment_id: str, filename: str, content: str | Dict[str, Any]) -> str:
        """Write redacted evidence content to the isolated assessment directory and return relative path."""
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", filename).lstrip(".")
        if not safe_name:
            safe_name = "evidence.txt"
        ev_dir = self.get_evidence_dir(assessment_id)
        file_path = ev_dir / safe_name
        if isinstance(content, dict):
            serialized = json.dumps(content, indent=2, default=str)
        else:
            serialized = str(content)
        file_path.write_text(redact_text(serialized), encoding="utf-8")
        try:
            return str(file_path.relative_to(SCAN_RESULTS_ROOT.parent))
        except ValueError:
            return str(file_path)

    async def run_safe_command(
        self,
        argv: Sequence[str],
        *,
        use_wsl_runtime: bool = False,
        timeout: Optional[float] = None,
        cancel_event: Optional[asyncio.Event] = None,
    ) -> Tuple[CommandResult, List[str]]:
        """
        Execute an explicit argument array without shell interpolation.
        Returns (CommandResult, redacted_argv).
        """
        if not argv:
            raise ValueError("Command argument list cannot be empty.")
        clean_argv = [str(part) for part in argv]
        exec_argv = self.runtime.wrap_runtime_command(clean_argv) if use_wsl_runtime else clean_argv
        redacted_cmd = redact_command(clean_argv)
        effective_timeout = min(
            float(timeout or self.default_timeout_seconds),
            float(getattr(settings, "scan_job_timeout_seconds", 1800)),
        )
        result = await self.runtime.run_streaming_command(
            exec_argv,
            cancel_event=cancel_event,
            timeout=effective_timeout,
        )
        return result, redacted_cmd

    @staticmethod
    def decode_result_streams(result: CommandResult) -> Tuple[str, str]:
        return decode_output(result.stdout or b""), decode_output(result.stderr or b"")

    @staticmethod
    def utc_now_iso() -> str:
        return datetime.now(timezone.utc).isoformat()

    def validate_scope_and_target(
        self,
        scope: AssessmentTargetScope,
        config: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Validate scope authorization and verify target type applicability."""
        normalized_host = ScopeAuthorizationGuard.validate(scope)
        if not self.supports_target_type(scope.target_type):
            raise ToolInputValidationError(
                f"Tool '{self.tool_name}' does not apply to target_type='{scope.target_type}'. "
                f"Supported types: {list(self.supported_target_types)}."
            )
        self.validate_tool_config(normalized_host, scope, config or {})
        return normalized_host

    def validate_tool_config(
        self,
        normalized_host: str,
        scope: AssessmentTargetScope,
        config: Dict[str, Any],
    ) -> None:
        """Hook for subclasses to enforce tool-specific input/config rules."""
        if not _HOSTNAME_RE.match(normalized_host):
            try:
                ipaddress.ip_address(normalized_host)
            except ValueError:
                if scope.target_type in ("domain", "network_host"):
                    raise ToolInputValidationError(
                        f"Target '{normalized_host}' is not a valid RFC-1123 hostname or IP address."
                    )

    @abstractmethod
    async def check_availability(self) -> ToolAvailabilityStatus:
        """Detect binary/library availability and version without executing scans."""

    @abstractmethod
    async def execute(
        self,
        assessment_id: str,
        scope: AssessmentTargetScope,
        config: Optional[Dict[str, Any]] = None,
        cancel_event: Optional[asyncio.Event] = None,
    ) -> ToolExecutionResult:
        """Validate inputs, safely execute the tool, parse output, and return normalised findings."""
