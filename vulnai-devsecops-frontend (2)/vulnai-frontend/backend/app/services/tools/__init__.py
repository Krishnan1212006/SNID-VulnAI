"""
Phase 2 Modular Security Assessment Tool Adapters Package.
"""

from app.services.tools.base import (
    BaseToolAdapter,
    ScopeAuthorizationError,
    ScopeAuthorizationGuard,
    ToolInputValidationError,
    build_finding_id,
    compute_severity_distribution,
)
from app.services.tools.dig_service import DigService, dig_service, parse_dig_output, parse_dig_trace_output
from app.services.tools.nmap_service import NmapService, nmap_service, parse_nmap_xml

__all__ = [
    "BaseToolAdapter",
    "ScopeAuthorizationError",
    "ScopeAuthorizationGuard",
    "ToolInputValidationError",
    "build_finding_id",
    "compute_severity_distribution",
    "NmapService",
    "nmap_service",
    "parse_nmap_xml",
    "DigService",
    "dig_service",
    "parse_dig_output",
    "parse_dig_trace_output",
]
