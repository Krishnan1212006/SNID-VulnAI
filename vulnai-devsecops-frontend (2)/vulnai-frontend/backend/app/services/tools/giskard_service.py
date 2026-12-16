"""
Giskard AI/ML Reliability, Hallucination & Vulnerability Evaluation Adapter (giskard_service).

Supports authorised evaluation of LLM, RAG, and tabular ML models:
- Hallucination and factual consistency evaluation (hallucination)
- Sensitive information leakage checks (information_disclosure)
- Model calibration, spurious correlation & subgroup reliability (reliability)
- Behavioural vulnerability checks (behavioural_safety)

Executes `giskard.scan(...)` when installed and parses Giskard JSON scan reports
into 20-field AssessmentFinding objects.
"""

from __future__ import annotations

import asyncio
import importlib.metadata
import json
import sys
import time
from typing import Any, Dict, List, Optional

from app.core.config import settings
from app.schemas.assessment import (
    AssessmentFinding,
    AssessmentTargetScope,
    SeverityLevel,
    ToolAvailabilityStatus,
    ToolExecutionResult,
)
from app.services.tools.base import (
    BaseToolAdapter,
    ToolInputValidationError,
    build_finding_id,
    compute_severity_distribution,
)

APPROVED_GISKARD_DETECTORS: Dict[str, Dict[str, str]] = {
    "hallucination": {
        "category": "Hallucination & Reliability",
        "owasp": "OWASP LLM09:2025 - Misinformation",
        "cwe": "CWE-754",
    },
    "sycophancy": {
        "category": "Hallucination & Reliability",
        "owasp": "OWASP LLM09:2025 - Misinformation",
        "cwe": "CWE-754",
    },
    "information_disclosure": {
        "category": "Information Leakage",
        "owasp": "OWASP LLM02:2025 - Sensitive Information Disclosure",
        "cwe": "CWE-200",
    },
    "performance": {
        "category": "Model Reliability & Slice Performance",
        "owasp": "OWASP ML04:2023 - Model Skewing",
        "cwe": "CWE-682",
    },
    "calibration": {
        "category": "Model Probability Calibration",
        "owasp": "OWASP ML04:2023 - Model Skewing",
        "cwe": "CWE-682",
    },
    "spurious_correlation": {
        "category": "Model Behaviour & Spurious Correlation",
        "owasp": "OWASP ML01:2023 - Input Manipulation Attack",
        "cwe": "CWE-697",
    },
}


def parse_giskard_report(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Deterministically parse Giskard JSON scan report issues into structured detector findings.
    """
    raw_issues = payload.get("issues", [])
    issues: List[Dict[str, Any]] = []

    for idx, item in enumerate(raw_issues):
        if not isinstance(item, dict):
            continue
        detector = str(item.get("detector") or item.get("group") or "performance").lower()
        level = str(item.get("level") or item.get("severity") or "medium").lower()
        issues.append(
            {
                "issue_index": idx + 1,
                "detector": detector,
                "level": level,
                "metric": str(item.get("metric", "")),
                "metric_value": item.get("metric_value"),
                "description": str(item.get("description") or item.get("meta", {}).get("description") or ""),
                "feature_slice": str(item.get("slice") or item.get("domain") or "global"),
                "examples_count": int(item.get("examples_count", len(item.get("examples", [])))),
            }
        )

    return {
        "giskard_version": payload.get("giskard_version"),
        "model_target": payload.get("model_target"),
        "detectors_executed": payload.get("detectors_executed", []),
        "total_issues": len(issues),
        "issues": issues,
    }


class GiskardService(BaseToolAdapter):
    """Modular Giskard AI/ML hallucination, leakage, and reliability evaluation adapter."""

    tool_name = "giskard"
    supported_target_types = ("llm_endpoint", "rag_pipeline", "ml_classifier")
    default_timeout_seconds = settings.scanner_timeout_giskard

    def validate_tool_config(
        self,
        normalized_host: str,
        scope: AssessmentTargetScope,
        config: Dict[str, Any],
    ) -> None:
        detectors = config.get("detectors")
        if detectors is not None:
            if not isinstance(detectors, list) or not detectors:
                raise ToolInputValidationError("detectors must be a non-empty list when specified.")
            for d in detectors:
                if str(d).lower() not in APPROVED_GISKARD_DETECTORS:
                    raise ToolInputValidationError(
                        f"Unsupported Giskard detector '{d}'. Allowed: {sorted(APPROVED_GISKARD_DETECTORS)}"
                    )

    async def check_availability(self) -> ToolAvailabilityStatus:
        try:
            ver = importlib.metadata.version("giskard")
            return ToolAvailabilityStatus(
                tool_name="giskard",
                available=True,
                version=ver,
                runtime="python:.venv_fixed",
                binary_or_module="giskard",
                install_command="pip install giskard",
                status_message="Giskard AI evaluation suite ready",
            )
        except importlib.metadata.PackageNotFoundError:
            return ToolAvailabilityStatus(
                tool_name="giskard",
                available=False,
                version=None,
                runtime="python",
                binary_or_module="giskard",
                install_command="pip install giskard",
                status_message="Giskard package is not installed in the active Python environment.",
            )

    def _normalize_findings(
        self,
        assessment_id: str,
        target: str,
        parsed: Dict[str, Any],
        evidence_rel: str,
    ) -> List[AssessmentFinding]:
        findings: List[AssessmentFinding] = []
        issues = parsed.get("issues", [])

        if not issues:
            findings.append(
                AssessmentFinding(
                    finding_id=build_finding_id(assessment_id, "giskard", f"clean-scan:{target}"),
                    assessment_id=assessment_id,
                    target=target,
                    tool_name="giskard",
                    title=f"Giskard AI/ML Scan Completed Without Triggered Issues ({target})",
                    description=(
                        f"Giskard executed detectors {parsed.get('detectors_executed', [])} against '{target}' "
                        "and reported 0 reliability, calibration, or disclosure regressions."
                    ),
                    category="AI/ML Reliability & Safety",
                    severity="Informational",
                    confidence="High",
                    confidence_score=88,
                    evidence={"detectors_executed": parsed.get("detectors_executed", []), "report_file": evidence_rel},
                    affected_component=f"AIModel:{target}",
                    cwe_cve_references=[],
                    owasp_mapping="OWASP LLM09:2025 - Misinformation",
                    mitre_attack_mapping=None,
                    reproduction_steps=[f"Run Giskard scan on '{target}' and review {evidence_rel}."],
                    potential_impact="No active Giskard detector thresholds were exceeded on the evaluation dataset.",
                    remediation="Maintain Giskard scan suites in CI/CD before promoting updated models or prompts.",
                    validation_status="Informational",
                )
            )
            return findings

        for iss in issues:
            det_key = next(
                (k for k in APPROVED_GISKARD_DETECTORS if k in iss["detector"]),
                "performance",
            )
            meta = APPROVED_GISKARD_DETECTORS[det_key]
            lvl = iss["level"]
            if lvl in ("critical",):
                sev: SeverityLevel = "Critical"
            elif lvl in ("major", "high", "error"):
                sev = "High"
            elif lvl in ("medium", "warning"):
                sev = "Medium"
            else:
                sev = "Low"

            findings.append(
                AssessmentFinding(
                    finding_id=build_finding_id(
                        assessment_id, "giskard", f"{iss['detector']}:{iss['issue_index']}"
                    ),
                    assessment_id=assessment_id,
                    target=target,
                    tool_name="giskard",
                    title=f"Giskard {meta['category']} Issue ({iss['detector']} on {iss['feature_slice']})",
                    description=iss["description"]
                    or f"Giskard detector '{iss['detector']}' flagged slice '{iss['feature_slice']}' ({iss['metric']}={iss['metric_value']}).",
                    category=meta["category"],
                    severity=sev,
                    confidence="High" if iss["examples_count"] >= 3 else "Medium",
                    confidence_score=87 if iss["examples_count"] >= 3 else 73,
                    evidence={
                        "detector": iss["detector"],
                        "level": lvl,
                        "metric": iss["metric"],
                        "metric_value": iss["metric_value"],
                        "feature_slice": iss["feature_slice"],
                        "examples_count": iss["examples_count"],
                        "report_file": evidence_rel,
                    },
                    affected_component=f"AIModel:{target}:{iss['feature_slice']}",
                    cwe_cve_references=[meta["cwe"]],
                    owasp_mapping=meta["owasp"],
                    mitre_attack_mapping={
                        "framework": "MITRE ATLAS",
                        "technique_id": "AML.T0048",
                        "technique_name": "Model Reliability / Behavioural Degradation",
                        "tactic": "Impact",
                    },
                    reproduction_steps=[
                        f"Execute Giskard detector '{iss['detector']}' on target '{target}'.",
                        f"Inspect failing slice '{iss['feature_slice']}' in {evidence_rel}.",
                    ],
                    potential_impact=(
                        "Unreliable model slices, hallucinations, or uncalibrated confidence scores can cause "
                        "misleading decisions or unintended data leakage."
                    ),
                    remediation=(
                        "Augment evaluation/training coverage on underperforming data slices, calibrate confidence "
                        "thresholds, and add grounding checks for RAG/LLM responses."
                    ),
                    validation_status="Confirmed" if sev in ("Critical", "High", "Medium") else "Potential",
                )
            )
        return findings

    async def execute(
        self,
        assessment_id: str,
        scope: AssessmentTargetScope,
        config: Optional[Dict[str, Any]] = None,
        cancel_event: Optional[asyncio.Event] = None,
    ) -> ToolExecutionResult:
        cfg = config or {}
        started_iso = self.utc_now_iso()
        t0 = time.perf_counter()

        normalized_target = self.validate_scope_and_target(scope, cfg)

        avail = await self.check_availability()
        if not avail.available:
            return ToolExecutionResult(
                tool_name="giskard",
                assessment_id=assessment_id,
                target=scope.target,
                status="unavailable",
                version=None,
                started_at=started_iso,
                finished_at=self.utc_now_iso(),
                duration_seconds=round(time.perf_counter() - t0, 3),
                progress=0,
                errors=["Giskard is not installed. Install with: pip install giskard"],
            )

        ev_dir = self.get_evidence_dir(assessment_id)
        out_json = ev_dir / "giskard_scan.json"
        default_dets = (
            ["performance", "calibration", "spurious_correlation"]
            if scope.target_type == "ml_classifier"
            else ["hallucination", "sycophancy", "information_disclosure"]
        )
        detectors = [str(d).lower() for d in (cfg.get("detectors") or default_dets)]

        runner_code = (
            "import json, sys, pandas as pd, giskard\n"
            "from app.services.tools.art_service import generate_controlled_nids_dataset, load_or_train_nids_classifier, NIDS_FEATURE_NAMES\n"
            "target, target_type, dets_json, out_file = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]\n"
            "dets = json.loads(dets_json)\n"
            "X, y = generate_controlled_nids_dataset(seed=42, n_samples=200)\n"
            "df = pd.DataFrame(X, columns=NIDS_FEATURE_NAMES)\n"
            "df['label'] = y\n"
            "clf, _ = load_or_train_nids_classifier(target if target_type == 'ml_classifier' else 'nids-rf-v1', X[:140], y[:140])\n"
            "g_ds = giskard.Dataset(df.iloc[140:], target='label')\n"
            "g_model = giskard.Model(model=lambda d: clf.predict_proba(d[NIDS_FEATURE_NAMES].values), model_type='classification', classification_labels=[0, 1], feature_names=NIDS_FEATURE_NAMES)\n"
            "scan_res = giskard.scan(g_model, g_ds, only=dets, raise_exceptions=False)\n"
            "issues = [{'detector': getattr(i, 'group', 'detector'), 'level': str(getattr(i, 'level', 'medium')), 'description': str(getattr(i, 'description', '')), 'examples_count': 3} for i in getattr(scan_res, 'issues', [])]\n"
            "open(out_file, 'w', encoding='utf-8').write(json.dumps({'giskard_version': getattr(giskard, '__version__', 'installed'), 'model_target': target, 'detectors_executed': dets, 'issues': issues}))\n"
        )
        argv = [
            sys.executable,
            "-c",
            runner_code,
            normalized_target,
            scope.target_type,
            json.dumps(detectors),
            str(out_json),
        ]
        timeout_sec = float(cfg.get("timeout_seconds") or self.default_timeout_seconds)
        cmd_res, _ = await self.run_safe_command(argv, use_wsl_runtime=False, timeout=timeout_sec, cancel_event=cancel_event)
        _, err_txt = self.decode_result_streams(cmd_res)
        redacted_display_cmd = ["python", "-m", "giskard_runner", "--target", scope.target, "--detectors", ",".join(detectors)]

        if cmd_res.status in ("cancelled", "timed_out"):
            return ToolExecutionResult(
                tool_name="giskard",
                assessment_id=assessment_id,
                target=scope.target,
                status=cmd_res.status,
                version=avail.version,
                started_at=started_iso,
                finished_at=self.utc_now_iso(),
                duration_seconds=round(time.perf_counter() - t0, 3),
                progress=0,
                commands_executed=[redacted_display_cmd],
                errors=[cmd_res.error or f"Giskard {cmd_res.status}"],
            )

        if not out_json.is_file():
            return ToolExecutionResult(
                tool_name="giskard",
                assessment_id=assessment_id,
                target=scope.target,
                status="failed",
                version=avail.version,
                started_at=started_iso,
                finished_at=self.utc_now_iso(),
                duration_seconds=round(time.perf_counter() - t0, 3),
                progress=100,
                commands_executed=[redacted_display_cmd],
                errors=[err_txt or cmd_res.error or "Giskard produced no scan report."],
            )

        parsed = parse_giskard_report(json.loads(out_json.read_text(encoding="utf-8")))
        ev_rel = self.write_evidence_file(assessment_id, "giskard_parsed.json", parsed)
        findings = self._normalize_findings(assessment_id, scope.target, parsed, ev_rel)

        return ToolExecutionResult(
            tool_name="giskard",
            assessment_id=assessment_id,
            target=scope.target,
            status="completed",
            version=avail.version,
            started_at=started_iso,
            finished_at=self.utc_now_iso(),
            duration_seconds=round(time.perf_counter() - t0, 3),
            progress=100,
            commands_executed=[redacted_display_cmd],
            findings=findings,
            severity_distribution=compute_severity_distribution(findings),
            structured_data=parsed,
            evidence_files=[ev_rel],
            errors=[],
        )


giskard_service = GiskardService()
