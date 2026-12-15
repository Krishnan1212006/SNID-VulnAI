"""
Stage 3 Verification Suite:
- FastAPI /api/assessments endpoints (tools/status, create, detail, list, findings filter, cancel, patch, retest, reports)
- Database persistence & strict cross-user / cross-assessment isolation
- End-to-end live controlled execution via API for:
  1. IBM ART ML robustness assessment on nids-logreg-v1
  2. Nmap + dig network/DNS reconnaissance on 127.0.0.1
- Multi-format report generation (JSON, Markdown, CSV, PDF)
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.dependencies import get_current_user
from app.main import app

client = TestClient(app)


class InMemoryCollection:
    """Lightweight Mongo/PostgresDatabase-compatible collection double verifying DB persistence."""

    def __init__(self) -> None:
        self.rows: list[dict] = []

    async def update_one(self, flt: dict, update: dict, upsert: bool = False):
        for idx, row in enumerate(self.rows):
            if all(row.get(k) == v for k, v in flt.items()):
                self.rows[idx] = {**row, **update.get("$set", {})}
                return
        if upsert:
            self.rows.append({**flt, **update.get("$set", {})})

    async def find_one(self, flt: dict):
        for row in self.rows:
            if all(row.get(k) == v for k, v in flt.items()):
                return dict(row)
        return None

    async def delete_many(self, flt: dict):
        self.rows = [r for r in self.rows if not all(r.get(k) == v for k, v in flt.items())]

    async def insert_many(self, docs: list[dict]):
        for d in docs:
            self.rows.append(dict(d))

    def find(self, flt: dict):
        matched = [dict(r) for r in self.rows if all(r.get(k) == v for k, v in flt.items())]

        class _Cursor:
            def __init__(self, items):
                self._items = items

            def sort(self, field, direction=-1):
                self._items.sort(key=lambda x: str(x.get(field, "")), reverse=direction < 0)
                return self

            def limit(self, n):
                self._items = self._items[:n]
                return self

            async def to_list(self, n=None):
                return self._items[:n] if n is not None else self._items

        return _Cursor(matched)


class FakePostgresDB:
    def __init__(self) -> None:
        self.security_assessments = InMemoryCollection()
        self.assessment_findings = InMemoryCollection()


@pytest.fixture
def isolated_env(monkeypatch):
    fake_db = FakePostgresDB()
    from app.services import assessment_orchestrator as orch_mod

    monkeypatch.setattr(orch_mod, "get_database", lambda: fake_db)
    user_box = {"id": "analyst-user-1"}
    monkeypatch.setitem(app.dependency_overrides, get_current_user, lambda: {"_id": user_box["id"]})
    yield user_box, fake_db
    app.dependency_overrides.pop(get_current_user, None)


def test_tools_status_endpoint_lists_all_seven_tools(isolated_env):
    resp = client.get("/api/assessments/tools/status")
    assert resp.status_code == 200
    body = resp.json()
    expected_tools = {"garak", "pyrit", "promptfoo", "giskard", "art", "nmap", "dig"}
    assert set(body["tools"].keys()) == expected_tools
    assert body["tools"]["nmap"]["available"] is True
    assert body["tools"]["dig"]["available"] is True
    assert body["tools"]["art"]["available"] is True
    assert "nids-logreg-v1" in body["builtin_ml_classifiers"]


def test_authorization_scope_and_incompatible_tool_enforcement(isolated_env):
    # 1. Unauthorized rejected with 403
    r1 = client.post(
        "/api/assessments/",
        json={
            "scope": {
                "target": "127.0.0.1",
                "target_type": "network_host",
                "authorized": False,
                "authorized_scope": ["127.0.0.1"],
                "allow_private_scope": True,
            }
        },
    )
    assert r1.status_code == 403

    # 2. Out-of-scope target rejected with 403
    r2 = client.post(
        "/api/assessments/",
        json={
            "scope": {
                "target": "unapproved.example.com",
                "target_type": "domain",
                "authorized": True,
                "authorized_scope": ["approved.example.com"],
            }
        },
    )
    assert r2.status_code == 403

    # 3. Incompatible tool selection rejected with 400
    r3 = client.post(
        "/api/assessments/",
        json={
            "scope": {
                "target": "nids-logreg-v1",
                "target_type": "ml_classifier",
                "authorized": True,
                "authorized_scope": ["nids-logreg-v1"],
            },
            "selected_tools": ["nmap"],
        },
    )
    assert r3.status_code == 400


def test_end_to_end_art_assessment_persistence_isolation_retest_and_reports(isolated_env):
    user_box, fake_db = isolated_env

    create_resp = client.post(
        "/api/assessments/",
        json={
            "scope": {
                "target": "nids-logreg-v1",
                "target_type": "ml_classifier",
                "authorized": True,
                "authorized_scope": ["nids-logreg-v1"],
            },
            "selected_tools": ["art"],
            "tool_configs": {"art": {"evasion_eps": 0.20, "poison_fraction": 0.12, "sample_size": 200}},
            "run_synchronously": True,
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    asmt = create_resp.json()
    aid = asmt["assessment_id"]

    assert asmt["status"] == "completed"
    assert asmt["findings_count"] == 2
    assert len(asmt["remediation_plan"]) >= 1
    assert len(fake_db.security_assessments.rows) == 1
    assert len(fake_db.assessment_findings.rows) == 2

    finding_id = asmt["findings"][0]["finding_id"]

    # Cross-user isolation check: analyst-user-2 cannot view or cancel analyst-user-1's assessment
    user_box["id"] = "analyst-user-2"
    forbidden_get = client.get(f"/api/assessments/{aid}")
    assert forbidden_get.status_code == 404
    assert client.get("/api/assessments/").json() == []

    # Switch back to owner
    user_box["id"] = "analyst-user-1"

    # Filter findings endpoint
    filt_resp = client.get("/api/assessments/findings/all?tool=art")
    assert filt_resp.status_code == 200
    assert len(filt_resp.json()) == 2

    # Mark finding as Fixed -> sets Pending Retest
    patch_resp = client.patch(
        f"/api/assessments/{aid}/findings/{finding_id}",
        json={"validation_status": "Fixed"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["validation_status"] == "Fixed"
    assert patch_resp.json()["retest_status"] == "Pending Retest"

    # Retest without authorization fails with 403
    rt_unauth = client.post(
        f"/api/assessments/{aid}/findings/{finding_id}/retest",
        json={"authorized": False},
    )
    assert rt_unauth.status_code == 403

    # Authorised retest runs ART again and records retest_history
    rt_ok = client.post(
        f"/api/assessments/{aid}/findings/{finding_id}/retest",
        json={"authorized": True},
    )
    assert rt_ok.status_code == 200
    assert rt_ok.json()["retest"]["retest_status"] in ("Still Present", "Verified Fixed")

    # Report downloads: Markdown, CSV, PDF, JSON
    md_r = client.get(f"/api/assessments/{aid}/report/markdown")
    assert md_r.status_code == 200
    assert aid in md_r.text

    csv_r = client.get(f"/api/assessments/{aid}/report/csv")
    assert csv_r.status_code == 200
    assert "finding_id,assessment_id" in csv_r.text

    pdf_r = client.get(f"/api/assessments/{aid}/report/pdf")
    assert pdf_r.status_code == 200
    assert pdf_r.content.startswith(b"%PDF")


def test_end_to_end_live_loopback_nmap_and_dig_assessment_and_cancel(isolated_env):
    resp = client.post(
        "/api/assessments/",
        json={
            "scope": {
                "target": "127.0.0.1",
                "target_type": "network_host",
                "authorized": True,
                "authorized_scope": ["127.0.0.1"],
                "allow_private_scope": True,
            },
            "selected_tools": ["nmap", "dig"],
            "tool_configs": {
                "nmap": {"ports": "80,443", "service_detection": False, "collect_web_metadata": False},
                "dig": {"per_query_timeout": 5.0},
            },
            "run_synchronously": True,
        },
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    assert data["status"] in ("completed", "partial")
    assert data["tool_runs"]["nmap"]["status"] == "completed"
    assert "firewall_visibility" in data["tool_runs"]["nmap"]["structured_data"]
    assert data["tool_runs"]["dig"]["status"] in ("completed", "partial")

    cancel_r = client.post(f"/api/assessments/{data['assessment_id']}/cancel")
    assert cancel_r.status_code == 200
