"""
FastAPI Router for Phase 2 Multi-Tool AI, Network & DNS Security Assessments (/api/assessments).
"""

from __future__ import annotations

import io
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from app.dependencies import get_current_user
from app.routers.audit import log_audit_action
from app.schemas.assessment import (
    AssessmentTargetScope,
    RetestStatus,
    ToolName,
    ValidationStatus,
)
from app.services.assessment_orchestrator import assessment_orchestrator
from app.services.tools import (
    ScopeAuthorizationError,
    TOOL_ADAPTER_REGISTRY,
    ToolInputValidationError,
    get_applicable_tools,
    web_discovery_service,
)
from app.services.tools.art_service import BUILTIN_MODEL_IDS

router = APIRouter()


class AssessmentCreateRequest(BaseModel):
    scope: AssessmentTargetScope
    selected_tools: Optional[List[ToolName]] = Field(
        default=None,
        description="Optional subset of applicable tools to execute. Defaults to all applicable tools for target_type.",
    )
    tool_configs: Dict[str, Dict[str, Any]] = Field(
        default_factory=dict,
        description="Optional per-tool configuration overrides (validated per adapter).",
    )
    include_network_recon: bool = Field(
        default=False,
        description="Also run Nmap and dig reconnaissance when assessing a network-hosted AI or web endpoint.",
    )
    enable_web_discovery: bool = Field(
        default=False,
        description="Run separate authorised Website-Wide URL & Endpoint Discovery stage correlated with Nmap/dig.",
    )
    web_discovery_config: Dict[str, Any] = Field(
        default_factory=dict,
        description="Optional configuration for Web Discovery (max_pages, enable_gobuster).",
    )
    run_synchronously: bool = Field(
        default=False,
        description="Wait for workflow completion before returning (useful for fast ML/DNS evaluations & CI gates).",
    )


class FindingStatusUpdateRequest(BaseModel):
    validation_status: Optional[ValidationStatus] = None
    retest_status: Optional[RetestStatus] = None


class FindingRetestRequest(BaseModel):
    authorized: bool = Field(
        default=False,
        description="Explicit user confirmation authorizing active retest execution against the target.",
    )


async def _safe_audit(user_id: Any, action: str, details: Dict[str, Any]) -> None:
    try:
        await log_audit_action(user_id, action, details)
    except Exception:
        pass


@router.get("/tools/status")
async def get_tools_status(current_user: dict = Depends(get_current_user)):
    """Return live availability, version, runtime, and supported target types for all 7 tools + Web Discovery stage."""
    statuses = await assessment_orchestrator.check_all_tools_availability()
    for name, adapter in TOOL_ADAPTER_REGISTRY.items():
        if name in statuses:
            statuses[name]["supported_target_types"] = list(adapter.supported_target_types)

    web_stage_status = await web_discovery_service.check_status()

    return {
        "tools": statuses,
        "web_discovery_stage": web_stage_status,
        "target_type_matrix": {
            tt: get_applicable_tools(tt)  # type: ignore[arg-type]
            for tt in ("domain", "network_host", "web_application", "llm_endpoint", "rag_pipeline", "ml_classifier")
        },
        "builtin_ml_classifiers": BUILTIN_MODEL_IDS,
    }


@router.post("/", status_code=status.HTTP_201_CREATED)
async def create_assessment(
    payload: AssessmentCreateRequest,
    current_user: dict = Depends(get_current_user),
):
    """Validate scope & target allowlist, select applicable tools, and execute assessment workflow."""
    owner_id = str(current_user["_id"])
    try:
        doc = await assessment_orchestrator.create_and_start_assessment(
            owner_id=owner_id,
            scope=payload.scope,
            selected_tools=payload.selected_tools,
            tool_configs=payload.tool_configs,
            include_network_recon=payload.include_network_recon,
            enable_web_discovery=payload.enable_web_discovery,
            web_discovery_config=payload.web_discovery_config,
            run_synchronously=payload.run_synchronously,
        )
    except ScopeAuthorizationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ToolInputValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    await _safe_audit(
        owner_id,
        "Started Security Assessment",
        {
            "assessment_id": doc["assessment_id"],
            "target": payload.scope.target,
            "target_type": payload.scope.target_type,
            "tools": doc.get("applicable_tools", []),
        },
    )
    return doc


@router.get("/")
async def list_assessments(
    limit: int = Query(default=30, ge=1, le=200),
    current_user: dict = Depends(get_current_user),
):
    """Return assessment history strictly isolated to the authenticated user."""
    owner_id = str(current_user["_id"])
    return await assessment_orchestrator.list_assessments(owner_id=owner_id, limit=limit)


@router.get("/findings/all")
async def list_all_findings(
    target: Optional[str] = Query(default=None),
    tool: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    confidence: Optional[str] = Query(default=None),
    validation_status: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    limit: int = Query(default=250, ge=1, le=1000),
    current_user: dict = Depends(get_current_user),
):
    """Filter findings across the authenticated user's assessments by target, tool, severity, confidence, date, and validation status."""
    owner_id = str(current_user["_id"])
    return await assessment_orchestrator.list_all_owner_findings(
        owner_id=owner_id,
        target=target,
        tool=tool,
        severity=severity,
        confidence=confidence,
        validation_status=validation_status,
        date_from=date_from,
        limit=limit,
    )


@router.get("/{assessment_id}")
async def get_assessment_detail(
    assessment_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Retrieve a single owner-isolated assessment with findings, tool telemetry, remediation plan, and retest history."""
    owner_id = str(current_user["_id"])
    doc = await assessment_orchestrator.get_assessment(assessment_id=assessment_id, owner_id=owner_id)
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")
    return doc


@router.post("/{assessment_id}/cancel")
async def cancel_assessment(
    assessment_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Cancel a running assessment job and clean up subprocesses."""
    owner_id = str(current_user["_id"])
    try:
        doc = await assessment_orchestrator.cancel_assessment(assessment_id=assessment_id, owner_id=owner_id)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.") from exc

    await _safe_audit(owner_id, "Cancelled Security Assessment", {"assessment_id": assessment_id})
    return doc


@router.patch("/{assessment_id}/findings/{finding_id}")
async def update_finding_status(
    assessment_id: str,
    finding_id: str,
    payload: FindingStatusUpdateRequest,
    current_user: dict = Depends(get_current_user),
):
    """Update a finding's validation_status (e.g. mark Fixed or False Positive) or retest_status."""
    owner_id = str(current_user["_id"])
    try:
        updated = await assessment_orchestrator.update_finding_status(
            assessment_id=assessment_id,
            finding_id=finding_id,
            owner_id=owner_id,
            validation_status=payload.validation_status,
            retest_status=payload.retest_status,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return updated


@router.post("/{assessment_id}/findings/{finding_id}/retest")
async def retest_finding(
    assessment_id: str,
    finding_id: str,
    payload: FindingRetestRequest,
    current_user: dict = Depends(get_current_user),
):
    """Initiate an explicitly authorised retest for a finding and record verification outcome."""
    owner_id = str(current_user["_id"])
    try:
        result = await assessment_orchestrator.retest_finding(
            assessment_id=assessment_id,
            finding_id=finding_id,
            owner_id=owner_id,
            authorized=payload.authorized,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ScopeAuthorizationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    await _safe_audit(
        owner_id,
        "Executed Finding Retest",
        {"assessment_id": assessment_id, "finding_id": finding_id, "outcome": result["retest"]["retest_status"]},
    )
    return result


@router.get("/{assessment_id}/report/{fmt}")
async def download_assessment_report(
    assessment_id: str,
    fmt: Literal["json", "markdown", "md", "csv", "pdf"],
    current_user: dict = Depends(get_current_user),
):
    """Download an owner-scoped assessment report as JSON, Markdown, CSV, or PDF."""
    owner_id = str(current_user["_id"])
    doc = await assessment_orchestrator.get_assessment(assessment_id=assessment_id, owner_id=owner_id)
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")

    if fmt == "json":
        return doc
    if fmt in ("markdown", "md"):
        md_text = assessment_orchestrator.export_markdown_report(doc)
        return PlainTextResponse(
            content=md_text,
            media_type="text/markdown",
            headers={"Content-Disposition": f"attachment; filename=assessment_{assessment_id}.md"},
        )
    if fmt == "csv":
        csv_text = assessment_orchestrator.export_csv_report(doc)
        return PlainTextResponse(
            content=csv_text,
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=assessment_{assessment_id}.csv"},
        )
    pdf_buf: io.BytesIO = assessment_orchestrator.export_pdf_report(doc)
    return StreamingResponse(
        pdf_buf,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=assessment_{assessment_id}.pdf"},
    )
