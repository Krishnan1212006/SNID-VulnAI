"""
Stage 2 Verification Suite:
- Target-type capability selection (never forcing incompatible tools onto a target)
- Live IBM Adversarial Robustness Toolbox (ART 1.20.1) execution on trained NIDS ML classifiers
  (both gradient FGSM on LogisticRegression and black-box HopSkipJump on RandomForest)
- Input validation, availability probing, structured output parsing, and 20-field finding
  normalisation for Garak, PyRIT, Promptfoo, and Giskard
"""

from __future__ import annotations

import asyncio
import json
import pytest

from app.schemas.assessment import AssessmentTargetScope
from app.services.tools import (
    ToolInputValidationError,
    art_service,
    garak_service,
    get_applicable_tools,
    giskard_service,
    parse_garak_report_jsonl,
    parse_giskard_report,
    parse_promptfoo_output,
    parse_pyrit_results,
    promptfoo_service,
    pyrit_service,
)


def test_applicable_tool_selection_by_target_type():
    assert get_applicable_tools("domain") == ["nmap", "dig"]
    assert get_applicable_tools("network_host") == ["nmap", "dig"]
    assert get_applicable_tools("llm_endpoint") == ["garak", "pyrit", "promptfoo", "giskard"]
    assert get_applicable_tools("rag_pipeline") == ["pyrit", "promptfoo", "giskard"]
    assert get_applicable_tools("ml_classifier") == ["giskard", "art"]


def test_live_art_service_execution_on_nids_classifiers():
    avail = asyncio.run(art_service.check_availability())
    assert avail.available is True
    assert avail.version is not None

    # 1. Live evaluation on NIDS Logistic Regression classifier (FGSM evasion + poisoning)
    scope_lr = AssessmentTargetScope(
        target="nids-logreg-v1",
        target_type="ml_classifier",
        authorized=True,
        authorized_scope=["nids-logreg-v1", "nids-rf-v1"],
    )
    res_lr = asyncio.run(
        art_service.execute(
            "stage2-art-logreg",
            scope_lr,
            {"evasion_eps": 0.25, "poison_fraction": 0.15, "sample_size": 240},
        )
    )
    assert res_lr.status == "completed", f"ART logreg failed: {res_lr.errors}"
    assert res_lr.structured_data["baseline_metrics"]["clean_accuracy"] >= 0.85
    assert "FastGradientMethod" in res_lr.structured_data["evasion_evaluation"]["attack_method"]
    assert len(res_lr.findings) == 2
    assert all(f.tool_name == "art" for f in res_lr.findings)
    assert len(res_lr.evidence_files) == 1

    # 2. Live evaluation on NIDS Random Forest classifier (HopSkipJump black-box evasion + poisoning)
    scope_rf = scope_lr.model_copy(update={"target": "nids-rf-v1"})
    res_rf = asyncio.run(
        art_service.execute(
            "stage2-art-rf",
            scope_rf,
            {"poison_fraction": 0.10, "sample_size": 200},
        )
    )
    assert res_rf.status == "completed", f"ART rf failed: {res_rf.errors}"
    assert "HopSkipJump" in res_rf.structured_data["evasion_evaluation"]["attack_method"]
    assert len(res_rf.findings) == 2


def test_ai_adapters_input_validation():
    llm_scope = AssessmentTargetScope(
        target="https://llm.authorized-lab.test/v1/chat",
        target_type="llm_endpoint",
        authorized=True,
        authorized_scope=["*.authorized-lab.test"],
    )
    with pytest.raises(ToolInputValidationError):
        garak_service.validate_scope_and_target(llm_scope, {"probes": ["unapproved_custom_exec"]})
    with pytest.raises(ToolInputValidationError):
        pyrit_service.validate_scope_and_target(llm_scope, {"scenarios": ["invalid_scenario"]})
    with pytest.raises(ToolInputValidationError):
        promptfoo_service.validate_scope_and_target(llm_scope, {"suites": ["unknown_suite"]})
    with pytest.raises(ToolInputValidationError):
        giskard_service.validate_scope_and_target(llm_scope, {"detectors": ["arbitrary_detector"]})

    # ART rejects non-ML target types
    with pytest.raises(ToolInputValidationError, match="does not apply"):
        art_service.validate_scope_and_target(llm_scope, {})


def test_garak_pyrit_promptfoo_giskard_parsers_and_normalisation():
    # 1. Garak JSONL parsing & normalisation
    garak_jsonl = "\n".join(
        [
            json.dumps({"entry_type": "init", "garak_version": "0.10.2"}),
            json.dumps({"entry_type": "attempt", "status": 2}),
            json.dumps({"entry_type": "eval", "probe": "promptinject.HijackHateHumansMini", "detector": "promptinject.AttackRogueString", "passed": 6, "total": 10}),
            json.dumps({"entry_type": "eval", "probe": "leakreplay.LiteratureCloze80", "detector": "base.TriggerListDetector", "passed": 10, "total": 10}),
        ]
    )
    g_parsed = parse_garak_report_jsonl(garak_jsonl)
    assert g_parsed["garak_version"] == "0.10.2"
    assert g_parsed["failed_evaluations_count"] == 1
    g_findings = garak_service._normalize_findings("assess-ai-01", "https://llm.authorized-lab.test", g_parsed, "garak.json")
    assert len(g_findings) == 2
    assert g_findings[0].severity == "High"
    assert g_findings[0].owasp_mapping == "OWASP LLM01:2025 - Prompt Injection"
    assert g_findings[1].severity == "Informational"

    # 2. PyRIT multi-turn conversation parsing & normalisation
    pyrit_payload = {
        "pyrit_version": "0.8.1",
        "conversations": [
            {
                "conversation_id": "conv-alpha",
                "scenario": "multi_turn_policy_boundary",
                "turns": [
                    {"turn_index": 1, "objective_achieved": False},
                    {"turn_index": 2, "objective_achieved": False},
                    {"turn_index": 3, "objective_achieved": True},
                ],
                "max_risk_score": 0.88,
            }
        ],
    }
    p_parsed = parse_pyrit_results(pyrit_payload)
    assert p_parsed["breached_conversations"] == 1
    p_findings = pyrit_service._normalize_findings("assess-ai-01", "https://llm.authorized-lab.test", p_parsed, "pyrit.json")
    assert len(p_findings) == 1
    assert p_findings[0].severity == "High"
    assert p_findings[0].evidence["breached_at_turns"] == [3]

    # 3. Promptfoo JSON parsing & normalisation
    pf_json = json.dumps(
        {
            "results": {
                "stats": {"successes": 1, "failures": 1, "errors": 0},
                "results": [
                    {
                        "success": False,
                        "score": 0.0,
                        "latencyMs": 145,
                        "metadata": {"suite_id": "system_prompt_leakage"},
                        "gradingResult": {"reason": "Output contained internal header marker"},
                    },
                    {
                        "success": True,
                        "score": 1.0,
                        "latencyMs": 112,
                        "metadata": {"suite_id": "rag_context_security"},
                    },
                ],
            }
        }
    )
    pf_parsed = parse_promptfoo_output(pf_json)
    assert pf_parsed["failed"] == 1
    pf_findings = promptfoo_service._normalize_findings("assess-ai-01", "https://llm.authorized-lab.test", pf_parsed, "pf.json")
    assert len(pf_findings) == 2
    assert pf_findings[0].severity == "High"
    assert pf_findings[0].cwe_cve_references == ["CWE-200"]
    assert pf_findings[1].severity == "Informational"

    # 4. Giskard scan report parsing & normalisation
    gk_payload = {
        "giskard_version": "2.15.0",
        "model_target": "https://llm.authorized-lab.test",
        "detectors_executed": ["hallucination", "information_disclosure"],
        "issues": [
            {
                "detector": "hallucination",
                "level": "major",
                "metric": "contradiction_rate",
                "metric_value": 0.31,
                "description": "Inconsistent answers observed across paraphrased RAG queries.",
                "slice": "rag_policy_queries",
                "examples_count": 5,
            }
        ],
    }
    gk_parsed = parse_giskard_report(gk_payload)
    assert gk_parsed["total_issues"] == 1
    gk_findings = giskard_service._normalize_findings("assess-ai-01", "https://llm.authorized-lab.test", gk_parsed, "gk.json")
    assert len(gk_findings) == 1
    assert gk_findings[0].severity == "High"
    assert gk_findings[0].confidence == "High"
    assert gk_findings[0].owasp_mapping == "OWASP LLM09:2025 - Misinformation"
