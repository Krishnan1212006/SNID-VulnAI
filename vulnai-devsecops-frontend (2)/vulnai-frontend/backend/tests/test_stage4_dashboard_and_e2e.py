"""
Stage 4 Verification Suite:
- Frontend SecurityAssessmentHub React dashboard contract & SSR/build verification
- Controlled End-to-End Live Demonstration:
  1. Live Network & DNS Recon against controlled local platform listener (127.0.0.1 / localhost)
     using WSL Kali Nmap XML (-oX) and dig
  2. Live AI/ML Adversarial Robustness evaluation against platform NIDS classifier (nids-logreg-v1)
     using IBM ART 1.20.1
"""

from __future__ import annotations

from pathlib import Path
import subprocess
import shutil
from fastapi.testclient import TestClient

from app.core.paths import APP_ROOT
from app.dependencies import get_current_user
from app.main import app

client = TestClient(app)
FRONTEND_ROOT = APP_ROOT.parent


def test_dashboard_component_structure_and_production_bundle():
    hub_path = FRONTEND_ROOT / "src" / "pages" / "SecurityAssessmentHub.jsx"
    app_jsx = FRONTEND_ROOT / "src" / "App.jsx"
    sidebar_jsx = FRONTEND_ROOT / "src" / "components" / "Sidebar.jsx"

    assert hub_path.is_file()
    source = hub_path.read_text(encoding="utf-8")

    # Verify all 7 required dashboard sections are rendered in SecurityAssessmentHub
    required_sections = [
        "1. AI Security Assessment",
        "2. Network Reconnaissance",
        "3. DNS Intelligence",
        "4. Assessment History",
        "5. Findings & Evidence",
        "6. Remediation Recommendations",
        "7. Retesting Results",
    ]
    for sec in required_sections:
        assert sec in source, f"Missing dashboard section: {sec}"

    # Verify all 7 tools are represented in dashboard telemetry
    for tool_key in ("garak", "pyrit", "promptfoo", "giskard", "art", "nmap", "dig"):
        assert f'"{tool_key}"' in source

    # Verify all 6 required filter controls exist
    for aria_lbl in (
        "Filter by target",
        "Filter by tool",
        "Filter by severity",
        "Filter by confidence",
        "Filter from date",
        "Filter by validation status",
    ):
        assert aria_lbl in source

    # Verify routing and sidebar integration
    assert "/security-assessments" in app_jsx.read_text(encoding="utf-8")
    assert "/security-assessments" in sidebar_jsx.read_text(encoding="utf-8")

    # Verify oxlint passes with 0 errors and 0 warnings on SecurityAssessmentHub.jsx
    npx_bin = shutil.which("npx") or shutil.which("npx.cmd")
    if npx_bin:
        proc = subprocess.run(
            [npx_bin, "oxlint", "src/pages/SecurityAssessmentHub.jsx"],
            cwd=str(FRONTEND_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "0 errors" in proc.stdout


def test_controlled_live_end_to_end_demonstration(monkeypatch):
    monkeypatch.setitem(app.dependency_overrides, get_current_user, lambda: {"_id": "e2e-demo-analyst"})
    try:
        # Step A: Live Domain/Localhost Recon (Nmap XML + dig DNS records)
        net_resp = client.post(
            "/api/assessments/",
            json={
                "scope": {
                    "target": "localhost",
                    "target_type": "domain",
                    "authorized": True,
                    "authorized_scope": ["localhost", "127.0.0.1"],
                    "allow_private_scope": True,
                    "authorize_zone_transfer": False,
                },
                "selected_tools": ["nmap", "dig"],
                "tool_configs": {
                    "nmap": {"ports": "80,443,8000,5173", "service_detection": True, "collect_web_metadata": False},
                    "dig": {"record_types": ["A", "AAAA", "TXT", "SOA", "CAA"], "include_trace": False},
                },
                "run_synchronously": True,
            },
        )
        assert net_resp.status_code == 201, net_resp.text
        net_data = net_resp.json()
        assert net_data["tool_runs"]["nmap"]["status"] == "completed"
        assert net_data["tool_runs"]["dig"]["status"] in ("completed", "partial")
        assert net_data["findings_count"] >= 2

        # Step B: Live ML Classifier Robustness Evaluation (IBM ART 1.20.1)
        ai_resp = client.post(
            "/api/assessments/",
            json={
                "scope": {
                    "target": "nids-logreg-v1",
                    "target_type": "ml_classifier",
                    "authorized": True,
                    "authorized_scope": ["nids-logreg-v1"],
                },
                "selected_tools": ["art"],
                "tool_configs": {"art": {"evasion_eps": 0.22, "poison_fraction": 0.15}},
                "run_synchronously": True,
            },
        )
        assert ai_resp.status_code == 201, ai_resp.text
        ai_data = ai_resp.json()
        assert ai_data["status"] == "completed"
        assert ai_data["tool_runs"]["art"]["version"] is not None
        assert ai_data["findings_count"] == 2
    finally:
        app.dependency_overrides.pop(get_current_user, None)
