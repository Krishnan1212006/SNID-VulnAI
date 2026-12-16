"""
Phase 2 Modular Security Assessment Tool Adapters Registry.

Exposes all 7 dedicated service modules:
- garak_service
- pyrit_service
- promptfoo_service
- giskard_service
- art_service
- nmap_service
- dig_service
"""

from typing import Dict, List

from app.schemas.assessment import TargetType, ToolName
from app.services.tools.art_service import ArtService, art_service, run_art_nids_evaluation
from app.services.tools.base import (
    BaseToolAdapter,
    ScopeAuthorizationError,
    ScopeAuthorizationGuard,
    ToolInputValidationError,
    build_finding_id,
    compute_severity_distribution,
)
from app.services.tools.dig_service import DigService, dig_service, parse_dig_output, parse_dig_trace_output
from app.services.tools.garak_service import GarakService, garak_service, parse_garak_report_jsonl
from app.services.tools.giskard_service import GiskardService, giskard_service, parse_giskard_report
from app.services.tools.nmap_service import NmapService, nmap_service, parse_nmap_xml
from app.services.tools.promptfoo_service import PromptfooService, promptfoo_service, parse_promptfoo_output
from app.services.tools.pyrit_service import PyritService, pyrit_service, parse_pyrit_results
from app.services.tools.web_discovery_service import WebDiscoveryService, web_discovery_service

TOOL_ADAPTER_REGISTRY: Dict[ToolName, BaseToolAdapter] = {
    "nmap": nmap_service,
    "dig": dig_service,
    "garak": garak_service,
    "pyrit": pyrit_service,
    "promptfoo": promptfoo_service,
    "giskard": giskard_service,
    "art": art_service,
}


def get_applicable_tools(target_type: TargetType) -> List[ToolName]:
    """Return only the tools compatible with the given target_type (never forcing incompatible tools)."""
    return [
        name
        for name, adapter in TOOL_ADAPTER_REGISTRY.items()
        if adapter.supports_target_type(target_type)
    ]


__all__ = [
    "BaseToolAdapter",
    "ScopeAuthorizationError",
    "ScopeAuthorizationGuard",
    "ToolInputValidationError",
    "build_finding_id",
    "compute_severity_distribution",
    "TOOL_ADAPTER_REGISTRY",
    "get_applicable_tools",
    "NmapService",
    "nmap_service",
    "parse_nmap_xml",
    "DigService",
    "dig_service",
    "parse_dig_output",
    "parse_dig_trace_output",
    "GarakService",
    "garak_service",
    "parse_garak_report_jsonl",
    "PyritService",
    "pyrit_service",
    "parse_pyrit_results",
    "PromptfooService",
    "promptfoo_service",
    "parse_promptfoo_output",
    "GiskardService",
    "giskard_service",
    "parse_giskard_report",
    "ArtService",
    "art_service",
    "run_art_nids_evaluation",
    "WebDiscoveryService",
    "web_discovery_service",
]
