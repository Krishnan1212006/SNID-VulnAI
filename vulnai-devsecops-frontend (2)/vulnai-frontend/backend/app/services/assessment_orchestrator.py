"""
Phase 2 Unified Security Assessment Orchestrator (assessment_orchestrator).

Implements the complete 11-step assessment workflow:
1. Create owner-isolated assessment job.
2. Capture target and authorised scope.
3. Validate target, allowlists, SSRF protections, and scope via ScopeAuthorizationGuard.
4. Identify applicable tools based on target_type (never forcing incompatible tools).
5. Collect Network & DNS intelligence via nmap_service and dig_service when applicable.
6. Execute applicable AI/ML security adapters (garak, pyrit, promptfoo, giskard, art).
7. Parse & normalise outputs into 20-field AssessmentFinding records.
8. Correlate and prioritise findings (severity, validation status, confidence, cross-tool overlap).
9. Generate evidence-grounded explanations & remediation playbooks.
10. Generate downloadable reports (Markdown, JSON, CSV, PDF).
11. Support marking findings as fixed/validated and running authorised retests.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.config import settings
from app.database import get_database
from app.schemas.assessment import (
    AssessmentFinding,
    AssessmentTargetScope,
    RetestStatus,
    SeverityLevel,
    TargetType,
    ToolAvailabilityStatus,
    ToolExecutionResult,
    ToolName,
    ValidationStatus,
)
from app.services.redaction import redact_text
from app.services.tools import (
    ScopeAuthorizationGuard,
    TOOL_ADAPTER_REGISTRY,
    ToolInputValidationError,
    compute_severity_distribution,
    get_applicable_tools,
    web_discovery_service,
)

logger = logging.getLogger(__name__)

SEVERITY_RANK: Dict[SeverityLevel, int] = {
    "Critical": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Informational": 1,
}
VALIDATION_RANK: Dict[str, int] = {
    "Confirmed": 4,
    "Potential": 3,
    "Incomplete": 2,
    "Informational": 1,
    "Fixed": 0,
    "False Positive": -1,
}


class LiveAssessmentJob:
    """In-memory handle tracking active execution & cancellation for a running assessment."""

    def __init__(self, assessment_id: str, owner_id: str) -> None:
        self.assessment_id = assessment_id
        self.owner_id = owner_id
        self.cancel_event = asyncio.Event()
        self.task: Optional[asyncio.Task] = None
        self.tool_states: Dict[str, Dict[str, Any]] = {}


class AssessmentOrchestrator:
    """Manages tool availability, job orchestration, cancellation, persistence, reporting, and retesting."""

    def __init__(self) -> None:
        self._active_jobs: Dict[str, LiveAssessmentJob] = {}
        self._memory_assessments: Dict[str, Dict[str, Any]] = {}
        self._memory_findings: Dict[str, List[Dict[str, Any]]] = {}
        self._semaphore = asyncio.Semaphore(max(1, int(getattr(settings, "assessment_max_concurrency", 3))))

    @staticmethod
    def _utc_now_iso() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def new_assessment_id() -> str:
        return f"asmt-{secrets.token_hex(8)}"

    def _get_db_safe(self):
        try:
            return get_database()
        except Exception:
            return None

    async def check_all_tools_availability(self) -> Dict[str, Dict[str, Any]]:
        """Query live availability and version across all 7 modular tool services concurrently."""
        names = list(TOOL_ADAPTER_REGISTRY.keys())
        statuses: Sequence[ToolAvailabilityStatus] = await asyncio.gather(
            *(TOOL_ADAPTER_REGISTRY[name].check_availability() for name in names)
        )
        return {st.tool_name: st.model_dump() for st in statuses}

    def resolve_tools_for_assessment(
        self,
        scope: AssessmentTargetScope,
        selected_tools: Optional[List[ToolName]] = None,
        include_network_recon: bool = False,
    ) -> List[ToolName]:
        """
        Determine applicable tools for scope.target_type without forcing incompatible tools.
        Optionally includes nmap + dig when assessing a network-hosted AI/web endpoint.
        """
        applicable = list(get_applicable_tools(scope.target_type))
        if include_network_recon and scope.target_type in ("llm_endpoint", "rag_pipeline", "web_application"):
            for net_tool in ("nmap", "dig"):
                if net_tool not in applicable:
                    applicable.insert(0, net_tool)

        exec_order: Tuple[ToolName, ...] = ("dig", "nmap", "garak", "pyrit", "promptfoo", "giskard", "art")
        if not selected_tools:
            return [t for t in exec_order if t in applicable]

        invalid = [t for t in selected_tools if t not in applicable]
        if invalid:
            raise ToolInputValidationError(
                f"Selected tool(s) {invalid} are not compatible with target_type='{scope.target_type}'. "
                f"Applicable tools: {applicable}."
            )
        # Preserve deterministic ordering: dig DNS resolution FIRST, then Nmap, then AI security tools
        ordered: List[ToolName] = [t for t in exec_order if t in selected_tools]
        return ordered

    @staticmethod
    def correlate_and_prioritise_findings(findings: List[AssessmentFinding]) -> Tuple[List[AssessmentFinding], List[Dict[str, Any]]]:
        """
        Correlate multi-tool observations on shared components/categories and sort
        deterministically by Severity -> Validation Status -> Confidence Score.
        """
        by_component_cat: Dict[str, List[str]] = {}
        for f in findings:
            corr_key = f"{f.affected_component.lower()}::{f.category.lower()}"
            tools = by_component_cat.setdefault(corr_key, [])
            if f.tool_name not in tools:
                tools.append(f.tool_name)

        correlations: List[Dict[str, Any]] = []
        for corr_key, tools in by_component_cat.items():
            if len(tools) > 1:
                comp, cat = corr_key.split("::", 1)
                correlations.append(
                    {
                        "affected_component": comp,
                        "category": cat,
                        "corroborating_tools": tools,
                        "note": f"Corroborated across {len(tools)} independent tools ({', '.join(tools)}).",
                    }
                )

        sorted_findings = sorted(
            findings,
            key=lambda item: (
                SEVERITY_RANK.get(item.severity, 0),
                VALIDATION_RANK.get(item.validation_status, 0),
                item.confidence_score,
            ),
            reverse=True,
        )
        return sorted_findings, correlations

    @staticmethod
    def generate_remediation_recommendations(
        target: str,
        target_type: str,
        findings: Sequence[AssessmentFinding],
    ) -> List[Dict[str, Any]]:
        """
        Generate evidence-backed explanations and actionable remediation recommendations
        grouped by priority without fabricating findings or leaking secrets.
        """
        recommendations: List[Dict[str, Any]] = []
        for idx, f in enumerate(findings):
            if f.severity == "Informational" and len(findings) > 5 and idx >= 8:
                continue
            priority = (
                "P0 - Immediate"
                if f.severity == "Critical"
                else (
                    "P1 - High"
                    if f.severity == "High"
                    else ("P2 - Scheduled" if f.severity == "Medium" else ("P3 - Hardening" if f.severity == "Low" else "P4 - Baseline"))
                )
            )
            evidence_keys = list(f.evidence.keys())[:5]
            recommendations.append(
                {
                    "finding_id": f.finding_id,
                    "tool_name": f.tool_name,
                    "title": f.title,
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "priority": priority,
                    "affected_component": f.affected_component,
                    "owasp_mapping": f.owasp_mapping,
                    "cwe_cve_references": f.cwe_cve_references,
                    "ai_explanation": redact_text(
                        f"[{f.tool_name.upper()} Evidence Analysis] {f.description} "
                        f"(Corroborated via evidence fields: {', '.join(evidence_keys) if evidence_keys else 'tool telemetry'})."
                    ),
                    "recommended_fix": f.remediation,
                    "verification_steps": f.reproduction_steps,
                }
            )
        return recommendations

    async def _persist_assessment(self, doc: Dict[str, Any]) -> None:
        assessment_id = doc["assessment_id"]
        self._memory_assessments[assessment_id] = dict(doc)
        db = self._get_db_safe()
        if db is not None:
            try:
                await db.security_assessments.update_one(
                    {"assessment_id": assessment_id, "owner_id": doc["owner_id"]},
                    {"$set": doc},
                    upsert=True,
                )
            except Exception as exc:
                logger.warning("Postgres persist fallback for assessment %s: %s", assessment_id, exc)

    async def _persist_findings(
        self,
        assessment_id: str,
        owner_id: str,
        findings: Sequence[AssessmentFinding],
    ) -> None:
        docs = [{**f.model_dump(), "owner_id": owner_id} for f in findings]
        self._memory_findings[assessment_id] = docs
        db = self._get_db_safe()
        if db is not None:
            try:
                await db.assessment_findings.delete_many(
                    {"assessment_id": assessment_id, "owner_id": owner_id}
                )
                if docs:
                    await db.assessment_findings.insert_many(docs)
            except Exception as exc:
                logger.warning("Postgres findings persist fallback for %s: %s", assessment_id, exc)

    async def create_and_start_assessment(
        self,
        owner_id: str,
        scope: AssessmentTargetScope,
        selected_tools: Optional[List[ToolName]] = None,
        tool_configs: Optional[Dict[str, Dict[str, Any]]] = None,
        include_network_recon: bool = False,
        enable_web_discovery: bool = False,
        web_discovery_config: Optional[Dict[str, Any]] = None,
        run_synchronously: bool = False,
    ) -> Dict[str, Any]:
        """Validate target & scope, create owner-isolated assessment record, and launch workflow."""
        normalized_target = ScopeAuthorizationGuard.validate(scope)
        tools_to_run = self.resolve_tools_for_assessment(
            scope, selected_tools=selected_tools, include_network_recon=include_network_recon
        )

        # Pre-validate tool-specific configurations before launching background execution
        configs = tool_configs or {}
        for t_name in tools_to_run:
            adapter = TOOL_ADAPTER_REGISTRY[t_name]
            t_cfg = configs.get(t_name, {})
            if include_network_recon and t_name in ("nmap", "dig") and scope.target_type in ("llm_endpoint", "rag_pipeline"):
                net_scope = scope.model_copy(update={"target_type": "domain"})
                adapter.validate_scope_and_target(net_scope, t_cfg)
            else:
                adapter.validate_scope_and_target(scope, t_cfg)

        assessment_id = self.new_assessment_id()
        now_iso = self._utc_now_iso()

        tool_runs_init = {
            t: {
                "tool_name": t,
                "status": "queued",
                "version": None,
                "started_at": None,
                "finished_at": None,
                "duration_seconds": 0.0,
                "progress": 0,
                "findings_count": 0,
                "severity_distribution": {
                    "Critical": 0,
                    "High": 0,
                    "Medium": 0,
                    "Low": 0,
                    "Informational": 0,
                },
                "errors": [],
                "evidence_files": [],
                "structured_data": {},
            }
            for t in tools_to_run
        }

        run_web_stage = bool(enable_web_discovery) and (
            scope.target_type in ("domain", "web_application", "network_host") or include_network_recon
        )

        doc: Dict[str, Any] = {
            "assessment_id": assessment_id,
            "owner_id": str(owner_id),
            "target": scope.target,
            "normalized_target": normalized_target,
            "target_type": scope.target_type,
            "scope": scope.model_dump(),
            "applicable_tools": tools_to_run,
            "tool_configs": configs,
            "include_network_recon": include_network_recon,
            "enable_web_discovery": run_web_stage,
            "web_discovery_config": web_discovery_config or {},
            "web_discovery": None,
            "recon_correlation": None,
            "status": "running",
            "progress": 5,
            "created_at": now_iso,
            "started_at": now_iso,
            "finished_at": None,
            "duration_seconds": 0.0,
            "tool_runs": tool_runs_init,
            "findings_count": 0,
            "severity_distribution": {
                "Critical": 0,
                "High": 0,
                "Medium": 0,
                "Low": 0,
                "Informational": 0,
            },
            "correlations": [],
            "remediation_plan": [],
            "retest_history": [],
            "errors": [],
        }

        await self._persist_assessment(doc)

        live_job = LiveAssessmentJob(assessment_id=assessment_id, owner_id=str(owner_id))
        self._active_jobs[assessment_id] = live_job

        if run_synchronously:
            await self._execute_workflow(
                assessment_id,
                str(owner_id),
                scope,
                tools_to_run,
                configs,
                include_network_recon,
                run_web_stage,
                web_discovery_config or {},
                live_job,
            )
            return await self.get_assessment(assessment_id, str(owner_id))  # type: ignore[return-value]

        live_job.task = asyncio.create_task(
            self._execute_workflow(
                assessment_id,
                str(owner_id),
                scope,
                tools_to_run,
                configs,
                include_network_recon,
                run_web_stage,
                web_discovery_config or {},
                live_job,
            )
        )
        return doc

    async def _execute_workflow(
        self,
        assessment_id: str,
        owner_id: str,
        scope: AssessmentTargetScope,
        tools_to_run: List[ToolName],
        configs: Dict[str, Dict[str, Any]],
        include_network_recon: bool,
        run_web_stage: bool,
        web_discovery_config: Dict[str, Any],
        live_job: LiveAssessmentJob,
    ) -> None:
        t0 = time.perf_counter()
        doc = self._memory_assessments.get(assessment_id) or await self.get_assessment(assessment_id, owner_id)
        if not doc:
            return

        all_findings: List[AssessmentFinding] = []
        workflow_errors: List[str] = []
        total_steps = max(1, len(tools_to_run) + (1 if run_web_stage else 0))
        dig_resolution: Optional[Dict[str, Any]] = None
        nmap_structured: Optional[Dict[str, Any]] = None

        try:
            async with self._semaphore:
                for idx, t_name in enumerate(tools_to_run):
                    if live_job.cancel_event.is_set():
                        doc["tool_runs"][t_name]["status"] = "cancelled"
                        continue

                    doc["tool_runs"][t_name]["status"] = "running"
                    doc["tool_runs"][t_name]["started_at"] = self._utc_now_iso()
                    doc["tool_runs"][t_name]["progress"] = 20
                    doc["progress"] = int(round((idx / total_steps) * 85)) + 5
                    await self._persist_assessment(doc)

                    adapter = TOOL_ADAPTER_REGISTRY[t_name]
                    t_cfg = dict(configs.get(t_name, {}))
                    if t_name == "nmap" and dig_resolution is not None and "pre_resolved_dns" not in t_cfg:
                        t_cfg["pre_resolved_dns"] = dig_resolution

                    exec_scope = (
                        scope.model_copy(update={"target_type": "domain"})
                        if (include_network_recon and t_name in ("nmap", "dig") and scope.target_type in ("llm_endpoint", "rag_pipeline"))
                        else scope
                    )

                    # If dig ran before nmap and DNS resolution failed completely, do not launch invalid Nmap scan
                    if t_name == "nmap" and dig_resolution is not None and not dig_resolution.get("resolved", True):
                        dns_err = dig_resolution.get("resolution_error") or (
                            f"DNS resolution failed for '{scope.target}'; skipping Nmap network scan."
                        )
                        res = ToolExecutionResult(
                            tool_name="nmap",
                            assessment_id=assessment_id,
                            target=scope.target,
                            status="failed",
                            version=None,
                            started_at=doc["tool_runs"][t_name]["started_at"] or self._utc_now_iso(),
                            finished_at=self._utc_now_iso(),
                            duration_seconds=0.0,
                            progress=100,
                            structured_data={"hostname_ip_mapping": dig_resolution},
                            errors=[dns_err],
                        )
                    else:
                        try:
                            res = await adapter.execute(
                                assessment_id=assessment_id,
                                scope=exec_scope,
                                config=t_cfg,
                                cancel_event=live_job.cancel_event,
                            )
                        except Exception as exc:
                            logger.exception("Unhandled error in adapter %s", t_name)
                            res = ToolExecutionResult(
                                tool_name=t_name,
                                assessment_id=assessment_id,
                                target=scope.target,
                                status="failed",
                                version=None,
                                started_at=doc["tool_runs"][t_name]["started_at"] or self._utc_now_iso(),
                                finished_at=self._utc_now_iso(),
                                duration_seconds=0.0,
                                progress=100,
                                errors=[str(exc)],
                            )

                    if t_name == "dig" and isinstance(res.structured_data, dict):
                        dig_resolution = res.structured_data.get("resolution_summary")
                    elif t_name == "nmap" and isinstance(res.structured_data, dict):
                        nmap_structured = res.structured_data

                    all_findings.extend(res.findings)
                    if res.errors:
                        for err in res.errors:
                            workflow_errors.append(f"[{t_name}] {err}")

                    doc["tool_runs"][t_name] = {
                        "tool_name": t_name,
                        "status": res.status,
                        "version": res.version,
                        "started_at": res.started_at,
                        "finished_at": res.finished_at,
                        "duration_seconds": res.duration_seconds,
                        "progress": res.progress,
                        "commands_executed": res.commands_executed,
                        "findings_count": len(res.findings),
                        "severity_distribution": res.severity_distribution,
                        "errors": res.errors,
                        "evidence_files": res.evidence_files,
                        "structured_data": res.structured_data,
                    }
                    doc["progress"] = int(round(((idx + 1) / total_steps) * 85)) + 5
                    await self._persist_assessment(doc)

                # Separate Website-Wide URL Discovery Stage (never passes discovered paths to Nmap)
                resolved_ips: List[str] = []
                if nmap_structured and nmap_structured.get("resolved_addresses"):
                    resolved_ips = list(nmap_structured["resolved_addresses"])
                elif dig_resolution:
                    resolved_ips = list(dig_resolution.get("ipv4_addresses", [])) + list(
                        dig_resolution.get("ipv6_addresses", [])
                    )

                if run_web_stage and not live_job.cancel_event.is_set():
                    dns_ok = dig_resolution.get("resolved", True) if dig_resolution else True
                    if dns_ok:
                        try:
                            web_res, web_findings = await web_discovery_service.discover(
                                assessment_id=assessment_id,
                                scope=scope,
                                resolved_ips=resolved_ips,
                                nmap_structured=nmap_structured,
                                config=web_discovery_config,
                                cancel_event=live_job.cancel_event,
                            )
                            doc["web_discovery"] = web_res.model_dump()
                            all_findings.extend(web_findings)
                            for w_err in web_res.errors:
                                workflow_errors.append(f"[web_discovery] {w_err}")
                        except Exception as exc:
                            logger.exception("Web discovery stage failed")
                            workflow_errors.append(f"[web_discovery] {exc}")
                    else:
                        doc["web_discovery"] = {
                            "status": "skipped",
                            "errors": ["Skipped Web Discovery because DNS resolution failed for target."],
                            "endpoints": [],
                            "total_discovered": 0,
                        }

                # Build Hostname <-> IP <-> Service <-> Web Endpoint Correlation Summary
                if dig_resolution or nmap_structured or doc.get("web_discovery"):
                    fw_vis = (nmap_structured or {}).get("firewall_visibility", {})
                    doc["recon_correlation"] = {
                        "target_hostname": doc.get("normalized_target") or scope.target,
                        "resolved_ipv4": (dig_resolution or {}).get("ipv4_addresses")
                        or (nmap_structured or {}).get("hostname_ip_mapping", {}).get("ipv4_addresses", []),
                        "resolved_ipv6": (dig_resolution or {}).get("ipv6_addresses")
                        or (nmap_structured or {}).get("hostname_ip_mapping", {}).get("ipv6_addresses", []),
                        "cname_chain": (dig_resolution or {}).get("cname_chain", []),
                        "reachable_services": fw_vis.get("reachable_services", []),
                        "http_services": (nmap_structured or {}).get("http_metadata", []),
                        "tls_certificates": (nmap_structured or {}).get("tls_metadata", []),
                        "discovered_web_endpoints_count": (doc.get("web_discovery") or {}).get("total_discovered", 0),
                    }

            prioritised, correlations = self.correlate_and_prioritise_findings(all_findings)
            remediation_plan = self.generate_remediation_recommendations(
                scope.target, scope.target_type, prioritised
            )
            await self._persist_findings(assessment_id, owner_id, prioritised)

            tool_statuses = [tr["status"] for tr in doc["tool_runs"].values()]
            if live_job.cancel_event.is_set():
                overall_status = "cancelled"
            elif all(st in ("failed", "timed_out", "unavailable") for st in tool_statuses):
                overall_status = "failed" if any(st in ("failed", "timed_out") for st in tool_statuses) else "unavailable"
            elif any(st in ("failed", "timed_out", "partial", "unavailable") for st in tool_statuses):
                overall_status = "partial"
            else:
                overall_status = "completed"

            doc["status"] = overall_status
            doc["progress"] = 100
            doc["finished_at"] = self._utc_now_iso()
            doc["duration_seconds"] = round(time.perf_counter() - t0, 3)
            doc["findings_count"] = len(prioritised)
            doc["severity_distribution"] = compute_severity_distribution(prioritised)
            doc["correlations"] = correlations
            doc["remediation_plan"] = remediation_plan
            doc["errors"] = workflow_errors
            await self._persist_assessment(doc)
        finally:
            self._active_jobs.pop(assessment_id, None)

    async def cancel_assessment(self, assessment_id: str, owner_id: str) -> Dict[str, Any]:
        """Signal cancellation for a running owner-scoped assessment and update state."""
        doc = await self.get_assessment(assessment_id, owner_id)
        if not doc:
            raise KeyError("Assessment not found.")
        live = self._active_jobs.get(assessment_id)
        if live and live.owner_id == str(owner_id):
            live.cancel_event.set()
        if doc["status"] in ("running", "queued"):
            doc["status"] = "cancelled"
            doc["finished_at"] = self._utc_now_iso()
            await self._persist_assessment(doc)
        return doc

    async def get_assessment(self, assessment_id: str, owner_id: str) -> Optional[Dict[str, Any]]:
        """Fetch an assessment strictly isolated to (assessment_id, owner_id)."""
        db = self._get_db_safe()
        doc = None
        if db is not None:
            try:
                doc = await db.security_assessments.find_one(
                    {"assessment_id": assessment_id, "owner_id": str(owner_id)}
                )
            except Exception:
                doc = None
        if doc is None:
            cached = self._memory_assessments.get(assessment_id)
            if cached and cached.get("owner_id") == str(owner_id):
                doc = dict(cached)
        if not doc:
            return None
        doc.pop("_id", None)
        doc["findings"] = await self.get_assessment_findings(assessment_id, owner_id)
        return doc

    async def list_assessments(self, owner_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        """List assessment history strictly isolated to owner_id."""
        db = self._get_db_safe()
        items: List[Dict[str, Any]] = []
        if db is not None:
            try:
                docs = await db.security_assessments.find({"owner_id": str(owner_id)}).sort("created_at", -1).limit(limit).to_list(limit)
                for d in docs:
                    d.pop("_id", None)
                    items.append(d)
            except Exception:
                items = []
        if not items:
            items = [
                {k: v for k, v in d.items() if k != "_id"}
                for d in self._memory_assessments.values()
                if d.get("owner_id") == str(owner_id)
            ]
            items.sort(key=lambda x: str(x.get("created_at", "")), reverse=True)
        return items[:limit]

    async def get_assessment_findings(
        self,
        assessment_id: str,
        owner_id: str,
        *,
        tool: Optional[str] = None,
        severity: Optional[str] = None,
        confidence: Optional[str] = None,
        validation_status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Return findings for an owner's assessment with multi-dimensional filters."""
        db = self._get_db_safe()
        records: List[Dict[str, Any]] = []
        if db is not None:
            try:
                raw_docs = await db.assessment_findings.find(
                    {"assessment_id": assessment_id, "owner_id": str(owner_id)}
                ).to_list(1000)
                for r in raw_docs:
                    r.pop("_id", None)
                    records.append(r)
            except Exception:
                records = []
        if not records:
            records = [
                dict(r)
                for r in self._memory_findings.get(assessment_id, [])
                if r.get("owner_id") == str(owner_id)
            ]

        filtered: List[Dict[str, Any]] = []
        for r in records:
            if tool and str(r.get("tool_name", "")).lower() != tool.lower():
                continue
            if severity and str(r.get("severity", "")).lower() != severity.lower():
                continue
            if confidence and str(r.get("confidence", "")).lower() != confidence.lower():
                continue
            if validation_status and str(r.get("validation_status", "")).lower() != validation_status.lower():
                continue
            filtered.append(r)
        return filtered

    async def list_all_owner_findings(
        self,
        owner_id: str,
        *,
        target: Optional[str] = None,
        tool: Optional[str] = None,
        severity: Optional[str] = None,
        confidence: Optional[str] = None,
        validation_status: Optional[str] = None,
        date_from: Optional[str] = None,
        limit: int = 250,
    ) -> List[Dict[str, Any]]:
        """Cross-assessment owner-isolated finding query supporting all dashboard filters."""
        assessments = await self.list_assessments(owner_id, limit=100)
        combined: List[Dict[str, Any]] = []
        for asmt in assessments:
            aid = asmt["assessment_id"]
            f_list = await self.get_assessment_findings(
                aid,
                owner_id,
                tool=tool,
                severity=severity,
                confidence=confidence,
                validation_status=validation_status,
            )
            for f in f_list:
                if target and target.lower() not in str(f.get("target", "")).lower():
                    continue
                if date_from and str(f.get("first_detected_at", "")) < date_from:
                    continue
                combined.append(f)
                if len(combined) >= limit:
                    return combined
        return combined

    async def update_finding_status(
        self,
        assessment_id: str,
        finding_id: str,
        owner_id: str,
        *,
        validation_status: Optional[ValidationStatus] = None,
        retest_status: Optional[RetestStatus] = None,
    ) -> Dict[str, Any]:
        """Mark a finding as Fixed, Confirmed, False Positive, or Pending Retest."""
        findings = await self.get_assessment_findings(assessment_id, owner_id)
        target_finding = next((f for f in findings if f.get("finding_id") == finding_id), None)
        if not target_finding:
            raise KeyError(f"Finding '{finding_id}' not found in assessment '{assessment_id}'.")

        if validation_status is not None:
            target_finding["validation_status"] = validation_status
            if validation_status == "Fixed" and retest_status is None and target_finding.get("retest_status") == "Not Retested":
                target_finding["retest_status"] = "Pending Retest"
        if retest_status is not None:
            target_finding["retest_status"] = retest_status

        # Persist back
        validated_objs = [
            AssessmentFinding(**{k: v for k, v in item.items() if k != "owner_id"})
            for item in findings
        ]
        await self._persist_findings(assessment_id, owner_id, validated_objs)
        return target_finding

    async def retest_finding(
        self,
        assessment_id: str,
        finding_id: str,
        owner_id: str,
        authorized: bool = True,
    ) -> Dict[str, Any]:
        """
        Execute an explicitly authorised retest of a single finding using its originating tool adapter.
        Updates retest_status ('Verified Fixed', 'Still Present', or 'Retest Failed') and logs retest_history.
        """
        if not authorized:
            raise PermissionError("Explicit authorization is required to initiate a retest.")

        asmt = await self.get_assessment(assessment_id, owner_id)
        if not asmt:
            raise KeyError(f"Assessment '{assessment_id}' not found.")

        findings = asmt.get("findings", [])
        target_f = next((f for f in findings if f.get("finding_id") == finding_id), None)
        if not target_f:
            raise KeyError(f"Finding '{finding_id}' not found.")

        tool_name: ToolName = target_f["tool_name"]
        adapter = TOOL_ADAPTER_REGISTRY[tool_name]
        scope = AssessmentTargetScope(**asmt["scope"])
        scope.authorized = True
        ScopeAuthorizationGuard.validate(scope)

        include_net = bool(asmt.get("include_network_recon", False))
        exec_scope = (
            scope.model_copy(update={"target_type": "domain"})
            if (include_net and tool_name in ("nmap", "dig") and scope.target_type in ("llm_endpoint", "rag_pipeline"))
            else scope
        )
        t_cfg = (asmt.get("tool_configs") or {}).get(tool_name, {})

        retest_started = self._utc_now_iso()
        res = await adapter.execute(
            assessment_id=assessment_id,
            scope=exec_scope,
            config=t_cfg,
        )

        new_ids = {f.finding_id for f in res.findings}
        new_titles = {f.title for f in res.findings if f.severity != "Informational"}

        if res.status in ("failed", "timed_out", "unavailable", "cancelled"):
            outcome: RetestStatus = "Retest Failed"
            val_status: ValidationStatus = target_f.get("validation_status", "Potential")
        elif finding_id in new_ids or target_f["title"] in new_titles:
            outcome = "Still Present"
            val_status = "Confirmed" if target_f.get("severity") != "Informational" else "Informational"
        else:
            outcome = "Verified Fixed"
            val_status = "Fixed"

        updated_f = await self.update_finding_status(
            assessment_id,
            finding_id,
            owner_id,
            validation_status=val_status,
            retest_status=outcome,
        )

        retest_entry = {
            "retest_id": f"rt-{secrets.token_hex(4)}",
            "finding_id": finding_id,
            "finding_title": target_f["title"],
            "tool_name": tool_name,
            "tool_run_status": res.status,
            "retest_status": outcome,
            "validation_status": val_status,
            "started_at": retest_started,
            "finished_at": res.finished_at,
            "duration_seconds": res.duration_seconds,
            "errors": res.errors,
        }
        asmt_clean = {k: v for k, v in asmt.items() if k != "findings"}
        history = list(asmt_clean.get("retest_history") or [])
        history.insert(0, retest_entry)
        asmt_clean["retest_history"] = history
        await self._persist_assessment(asmt_clean)

        return {
            "assessment_id": assessment_id,
            "retest": retest_entry,
            "finding": updated_f,
        }

    # ------------------------------------------------------------------
    # Multi-Format Report Exporters (Markdown, JSON, CSV, PDF)
    # ------------------------------------------------------------------

    def export_markdown_report(self, assessment: Dict[str, Any]) -> str:
        findings = assessment.get("findings", [])
        dist = assessment.get("severity_distribution", {})
        lines = [
            f"# VulnAI Security Assessment Report — `{assessment['assessment_id']}`",
            "",
            f"- **Target:** `{assessment['target']}` (`{assessment['target_type']}`)",
            f"- **Authorized Scope:** `{', '.join(assessment.get('scope', {}).get('authorized_scope', []))}`",
            f"- **Status:** `{assessment['status'].upper()}`",
            f"- **Started:** `{assessment.get('started_at')}` | **Finished:** `{assessment.get('finished_at')}`",
            f"- **Total Findings:** `{len(findings)}` "
            f"(Critical: {dist.get('Critical', 0)}, High: {dist.get('High', 0)}, "
            f"Medium: {dist.get('Medium', 0)}, Low: {dist.get('Low', 0)}, Informational: {dist.get('Informational', 0)})",
            "",
            "## 1. Tool Execution Telemetry",
            "| Tool | Status | Version | Duration (s) | Findings |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
        for t_name, tr in (assessment.get("tool_runs") or {}).items():
            lines.append(
                f"| `{t_name}` | `{tr.get('status')}` | `{tr.get('version') or 'N/A'}` | "
                f"`{tr.get('duration_seconds', 0)}` | `{tr.get('findings_count', 0)}` |"
            )

        lines.extend(["", "## 2. Prioritised Findings & Evidence"])
        for idx, f in enumerate(findings, start=1):
            refs = ", ".join(f.get("cwe_cve_references") or []) or "None"
            lines.extend(
                [
                    f"### {idx}. [{f['severity']}] {f['title']}",
                    f"- **Finding ID:** `{f['finding_id']}` | **Tool:** `{f['tool_name']}`",
                    f"- **Confidence:** `{f['confidence']}` ({f.get('confidence_score', 85)}%) | **Validation:** `{f['validation_status']}` | **Retest:** `{f['retest_status']}`",
                    f"- **Affected Component:** `{f['affected_component']}`",
                    f"- **OWASP / CWE-CVE:** `{f.get('owasp_mapping') or 'N/A'}` / `{refs}`",
                    f"- **Description:** {f['description']}",
                    f"- **Potential Impact:** {f.get('potential_impact', '')}",
                    f"- **Remediation:** {f.get('remediation', '')}",
                    "",
                ]
            )
        return "\n".join(lines)

    def export_csv_report(self, assessment: Dict[str, Any]) -> str:
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "finding_id", "assessment_id", "target", "tool_name", "severity",
                "confidence", "confidence_score", "validation_status", "retest_status",
                "category", "title", "affected_component", "owasp_mapping",
                "cwe_cve_references", "remediation", "first_detected_at",
            ]
        )
        for f in assessment.get("findings", []):
            writer.writerow(
                [
                    f.get("finding_id"),
                    f.get("assessment_id"),
                    f.get("target"),
                    f.get("tool_name"),
                    f.get("severity"),
                    f.get("confidence"),
                    f.get("confidence_score"),
                    f.get("validation_status"),
                    f.get("retest_status"),
                    f.get("category"),
                    f.get("title"),
                    f.get("affected_component"),
                    f.get("owasp_mapping") or "",
                    ";".join(f.get("cwe_cve_references") or []),
                    f.get("remediation"),
                    f.get("first_detected_at"),
                ]
            )
        return buf.getvalue()

    def export_pdf_report(self, assessment: Dict[str, Any]) -> io.BytesIO:
        buf = io.BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=letter, title=f"VulnAI Assessment {assessment['assessment_id']}")
        styles = getSampleStyleSheet()
        story = [
            Paragraph(f"VulnAI Security Assessment Report: {assessment['assessment_id']}", styles["Title"]),
            Spacer(1, 10),
            Paragraph(
                f"<b>Target:</b> {assessment['target']} ({assessment['target_type']})<br/>"
                f"<b>Status:</b> {assessment['status'].upper()} | <b>Total Findings:</b> {len(assessment.get('findings', []))}",
                styles["Normal"],
            ),
            Spacer(1, 14),
            Paragraph("Tool Execution Summary", styles["Heading2"]),
        ]

        tool_rows = [["Tool", "Status", "Version", "Duration (s)", "Findings"]]
        for t_name, tr in (assessment.get("tool_runs") or {}).items():
            tool_rows.append(
                [
                    t_name,
                    str(tr.get("status", "")),
                    str(tr.get("version") or "N/A"),
                    str(tr.get("duration_seconds", 0)),
                    str(tr.get("findings_count", 0)),
                ]
            )
        tbl = Table(tool_rows, hAlign="LEFT")
        tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0e7490")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                ]
            )
        )
        story.extend([tbl, Spacer(1, 16), Paragraph("Normalised Findings", styles["Heading2"])])

        for f in assessment.get("findings", []):
            story.append(
                Paragraph(
                    f"<b>[{f['severity']}] {f['title']}</b> ({f['tool_name']} | Confidence: {f['confidence']} | Retest: {f['retest_status']})",
                    styles["Heading4"],
                )
            )
            story.append(Paragraph(f"<b>Component:</b> {f['affected_component']}<br/>{f['description']}", styles["Normal"]))
            story.append(Paragraph(f"<b>Remediation:</b> {f.get('remediation', '')}", styles["Normal"]))
            story.append(Spacer(1, 8))

        doc.build(story)
        buf.seek(0)
        return buf


assessment_orchestrator = AssessmentOrchestrator()
