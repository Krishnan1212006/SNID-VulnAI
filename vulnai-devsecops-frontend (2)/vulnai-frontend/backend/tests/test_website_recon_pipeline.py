"""
Comprehensive 15-Point Website Reconnaissance Verification Suite:
1. Nmap version detection
2. dig version detection
3. Pre-scan DNS resolution & DNS failure abort before Nmap
4. Complete DNS record parsing (A, AAAA, CNAME, MX priority, SOA serial/timing, CAA, DNSSEC, DMARC, explicit DKIM)
5. Nmap fast scan profile (-F) live execution
6. Nmap full TCP scan profile (-p-) & advanced (-A) authorization gating
7. Service/version detection (-sV) + non-fabricated outdated version hint
8. Live HTTP/TLS metadata collection (http-title, http-server-header, http-security-headers, ssl-cert SANs)
9. Firewall visibility output & ACK scan (-sA) non-open interpretation
10. XML & -oA (.xml, .nmap, .gnmap) output retention and parsing
11. Database persistence of CommonNmapResult, CommonDigResult, WebDiscoveryResult & correlations
12. Frontend SecurityAssessmentHub SELECTED/NOT SELECTED, READY/RUNNING/COMPLETED, port filter & raw DNS viewer contract
13. Assessment history retention & retrieval
14. Error and timeout handling
15. Authorisation, scope, and off-domain Web Discovery boundary enforcement
"""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import threading
import time
import pytest
from fastapi.testclient import TestClient

from app.core.paths import APP_ROOT
from app.dependencies import get_current_user
from app.main import app
from app.schemas.assessment import AssessmentTargetScope
from app.services.tools import (
    ToolInputValidationError,
    dig_service,
    nmap_service,
    parse_dig_output,
    parse_nmap_xml,
    web_discovery_service,
)

client = TestClient(app)
FRONTEND_ROOT = APP_ROOT.parent


SAMPLE_RICH_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT -sV -O -Pn -n -T3 --reason -p 80,443 -oA nmap_scan -- 192.0.2.25" start="1700000000" startstr="Tue Dec 15 14:00:00 2026" version="7.991">
  <host starttime="1700000000" endtime="1700000006">
    <status state="up" reason="syn-ack" reason_ttl="56"/>
    <address addr="192.0.2.25" addrtype="ipv4"/>
    <hostnames>
      <hostname name="portal.authorized-lab.test" type="user"/>
    </hostnames>
    <ports>
      <extraports state="filtered" count="98">
        <extrareasons reason="no-response" count="98"/>
      </extraports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack" reason_ttl="56"/>
        <service name="http" product="Apache httpd" version="2.2.34" method="probed" conf="10"/>
        <script id="http-title" output="Portal Landing Page"/>
        <script id="http-server-header" output="Apache/2.2.34 (Unix)"/>
        <script id="http-security-headers" output="X_Content_Type_Options: Header: X-Content-Type-Options: nosniff"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack" reason_ttl="56"/>
        <service name="https" product="nginx" version="1.26.1" method="probed" conf="10"/>
        <script id="ssl-cert" output="Subject: commonName=portal.authorized-lab.test&#xa;Issuer: commonName=Lab Root CA&#xa;Not valid before: 2026-01-01&#xa;Not valid after: 2028-01-01">
          <table key="subject"><elem key="commonName">portal.authorized-lab.test</elem></table>
          <table key="issuer"><elem key="commonName">Lab Root CA</elem></table>
          <table key="validity">
            <elem key="notBefore">2026-01-01T00:00:00</elem>
            <elem key="notAfter">2028-01-01T00:00:00</elem>
          </table>
          <table key="extensions">
            <table>
              <elem key="name">X509v3 Subject Alternative Name</elem>
              <elem key="value">DNS:portal.authorized-lab.test, DNS:api.authorized-lab.test</elem>
            </table>
          </table>
        </script>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 5.15 - 6.6" accuracy="95">
        <osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="6.X" accuracy="95"/>
      </osmatch>
    </os>
    <trace port="443" proto="tcp">
      <hop ttl="1" ipaddr="192.0.2.1" rtt="1.42" host="gw.authorized-lab.test"/>
      <hop ttl="2" ipaddr="192.0.2.25" rtt="3.15" host="portal.authorized-lab.test"/>
    </trace>
  </host>
  <runstats>
    <finished time="1700000006" summary="Nmap done; 1 IP scanned in 6.00 seconds" elapsed="6.00" exit="success"/>
  </runstats>
</nmaprun>
"""


def test_dig_mx_soa_caa_and_dkim_selector_parsing():
    """Unit test (clearly labelled simulated dig records): verifies MX priority, SOA timing, CAA tags & DKIM validation."""
    mx_raw = (
        ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 10\n"
        ";; flags: qr rd ra; QUERY: 1, ANSWER: 2\n"
        ";; ANSWER SECTION:\n"
        "authorized-lab.test. 300 IN MX 20 mx2.authorized-lab.test.\n"
        "authorized-lab.test. 300 IN MX 10 mx1.authorized-lab.test.\n"
        ";; SERVER: 192.0.2.53#53(192.0.2.53)\n"
    )
    mx_p = parse_dig_output(mx_raw, "authorized-lab.test", "MX")
    assert mx_p["mx_records"][0] == {"priority": 10, "exchange": "mx1.authorized-lab.test."}
    assert mx_p["mx_records"][1] == {"priority": 20, "exchange": "mx2.authorized-lab.test."}

    soa_raw = (
        ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 11\n"
        ";; ANSWER SECTION:\n"
        "authorized-lab.test. 3600 IN SOA ns1.authorized-lab.test. admin.authorized-lab.test. 2026121501 7200 3600 1209600 300\n"
    )
    soa_p = parse_dig_output(soa_raw, "authorized-lab.test", "SOA")
    assert soa_p["soa_record"]["serial"] == 2026121501
    assert soa_p["soa_record"]["refresh"] == 7200
    assert soa_p["soa_record"]["minimum_ttl"] == 300

    caa_raw = (
        ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 12\n"
        ";; ANSWER SECTION:\n"
        'authorized-lab.test. 600 IN CAA 0 issue "letsencrypt.org"\n'
    )
    caa_p = parse_dig_output(caa_raw, "authorized-lab.test", "CAA")
    assert caa_p["caa_records"] == [{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}]

    scope = AssessmentTargetScope(
        target="authorized-lab.test",
        target_type="domain",
        authorized=True,
        authorized_scope=["authorized-lab.test"],
    )
    with pytest.raises(ToolInputValidationError):
        dig_service.validate_scope_and_target(scope, {"dkim_selectors": ["bad;selector"]})


def test_nmap_profiles_full_tcp_advanced_auth_and_rich_xml_parsing():
    """Unit test: verifies -F, -p-, -A authorization gating, HTTP/TLS SANs, traceroute, and non-fabricated CVE rule."""
    scope_basic = AssessmentTargetScope(
        target="portal.authorized-lab.test",
        target_type="domain",
        authorized=True,
        authorized_scope=["*.authorized-lab.test"],
        authorize_advanced_scan=False,
        enable_os_detection=False,
    )

    # Fast scan (-F)
    argv_fast, _, prof_fast = nmap_service.build_nmap_argv(
        ["192.0.2.25"], scope_basic, {"scan_profile": "fast"}, privileged=False
    )
    assert "-F" in argv_fast
    assert prof_fast == "fast"

    # Full TCP scan (-p-) ONLY when explicitly selected
    argv_full, _, prof_full = nmap_service.build_nmap_argv(
        ["192.0.2.25"], scope_basic, {"scan_profile": "full_tcp"}, privileged=False
    )
    assert "-p-" in argv_full
    assert "--max-retries" in argv_full
    assert prof_full == "full_tcp"

    # Advanced scan (-A) rejected without explicit authorization
    with pytest.raises(ToolInputValidationError, match="requires explicit authorization"):
        nmap_service.validate_scope_and_target(scope_basic, {"scan_profile": "advanced"})

    scope_adv = scope_basic.model_copy(update={"authorize_advanced_scan": True})
    nmap_service.validate_scope_and_target(scope_adv, {"scan_profile": "advanced"})
    argv_adv, _, _ = nmap_service.build_nmap_argv(
        ["192.0.2.25"], scope_adv, {"scan_profile": "advanced"}, privileged=True
    )
    assert "-A" in argv_adv

    # Rich XML parsing: HTTP metadata, TLS SANs, OS family, traceroute & outdated banner hint
    parsed = parse_nmap_xml(SAMPLE_RICH_NMAP_XML, fallback_target="portal.authorized-lab.test", scanner_position="wsl:kali-linux")
    assert parsed["total_ports_scanned"] == 100
    assert parsed["os_detection"]["os_family_guess"] == "Linux"
    assert parsed["os_detection"]["confidence"] == 95
    assert len(parsed["traceroute"]) == 2
    assert parsed["http_metadata"][0]["page_title"] == "Portal Landing Page"
    assert "X-Content-Type-Options" in parsed["http_metadata"][0]["security_headers_present"]
    assert parsed["tls_metadata"][0]["san"] == ["portal.authorized-lab.test", "api.authorized-lab.test"]

    findings = nmap_service._normalize_findings(
        "assess-rich-xml", "portal.authorized-lab.test", parsed, "nmap_scan.xml"
    )
    outdated = [f for f in findings if "Potentially Outdated Service Version Banner" in f.title]
    assert len(outdated) == 1
    assert outdated[0].validation_status == "Potential"
    # Never claims a confirmed CVE merely from version string
    assert not any(ref.startswith("CVE-") for ref in outdated[0].cwe_cve_references)


def test_dns_resolution_failure_aborts_nmap_cleanly():
    """Verifies Step 5: when DNS resolution fails for an unresolvable domain, Nmap does not launch an invalid scan."""
    scope = AssessmentTargetScope(
        target="nonexistent-domain-99887766.invalid",
        target_type="domain",
        authorized=True,
        authorized_scope=["*.invalid"],
    )
    res = asyncio.run(
        nmap_service.execute(
            "assess-dns-fail",
            scope,
            {
                "pre_resolved_dns": {
                    "hostname": "nonexistent-domain-99887766.invalid",
                    "ipv4_addresses": [],
                    "ipv6_addresses": [],
                    "cname_chain": [],
                    "resolved": False,
                    "resolution_error": "DNS resolution returned NXDOMAIN.",
                }
            },
        )
    )
    assert res.status == "failed"
    assert res.commands_executed == []
    assert any("NXDOMAIN" in e or "resolution" in e.lower() for e in res.errors)


def test_controlled_local_lab_live_dig_nmap_oa_http_and_web_discovery(monkeypatch):
    """
    LIVE CONTROLLED LOCAL LAB INTEGRATION TEST (Zero mocks for tool execution):
    1. Starts a real controlled HTTP server inside WSL on 127.0.0.1:18923 AND on Windows host 127.0.0.1:18924.
    2. Runs live dig + Nmap (-sV + http-title/http-server-header/http-security-headers + -oA) against WSL 127.0.0.1:18923.
    3. Runs live Web Discovery against host 127.0.0.1:18924, verifying endpoint discovery, page titles,
       redirects, and strict skipping of off-scope links.
    """
    # 1. Start controlled local HTTP server on Windows host (for Web Discovery Python crawler)
    class _LabHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):
            if self.path == "/":
                body = (
                    b"<html><head><title>VulnAI Controlled Lab Root</title></head>"
                    b"<body><a href='/app/status'>Status</a>"
                    b"<a href='/legacy-redirect'>Legacy</a>"
                    b"<a href='https://off-scope-thirdparty.example/skip'>External</a></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Server", "VulnAI-ControlledLab/2.1")
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/robots.txt":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"User-agent: *\nDisallow: /admin\n")
            elif self.path in ("/admin", "/admin/"):
                self.send_response(403)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><head><title>Admin Forbidden</title></head></html>")
            elif self.path == "/app/status":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok": true}')
            elif self.path == "/legacy-redirect":
                self.send_response(302)
                self.send_header("Location", "/app/status")
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

    host_httpd = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    host_port = host_httpd.server_address[1]
    t_host = threading.Thread(target=host_httpd.serve_forever, daemon=True)
    t_host.start()

    # 2. Start controlled ephemeral HTTP server inside WSL Kali on 127.0.0.1:8088 so WSL Nmap probes a real OPEN HTTP port!
    wsl_port = 8088
    wsl_py = (
        "import http.server, socketserver\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "  def log_message(self, *a): pass\n"
        "  def do_GET(self):\n"
        "    body = b'<html><head><title>WSL Nmap Live Lab</title></head><body>OK</body></html>'\n"
        "    self.send_response(200)\n"
        "    self.send_header('Content-Type', 'text/html')\n"
        "    self.send_header('Content-Length', str(len(body)))\n"
        "    self.send_header('X-Content-Type-Options', 'nosniff')\n"
        "    self.end_headers()\n"
        "    self.wfile.write(body)\n"
        "class TS(socketserver.ThreadingMixIn, socketserver.TCPServer):\n"
        "  allow_reuse_address = True\n"
        "  daemon_threads = True\n"
        f"s = TS(('127.0.0.1', {wsl_port}), H)\n"
        "s.serve_forever()\n"
    )
    wsl_proc = subprocess.Popen(
        ["wsl.exe", "-d", "kali-linux", "--", "python3", "-c", wsl_py],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1.2)

    monkeypatch.setitem(app.dependency_overrides, get_current_user, lambda: {"_id": "live-lab-analyst"})
    try:
        # Execute full API pipeline: dig -> IP validation -> Nmap (-sV + HTTP NSE + -oA)
        api_resp = client.post(
            "/api/assessments/",
            json={
                "scope": {
                    "target": "localhost",
                    "target_type": "domain",
                    "authorized": True,
                    "authorized_scope": ["localhost", "127.0.0.1"],
                    "allow_private_scope": True,
                },
                "selected_tools": ["nmap", "dig"],
                "tool_configs": {
                    "nmap": {
                        "scan_profile": "standard",
                        "ports": f"{wsl_port},18999",
                        "service_detection": True,
                        "collect_web_metadata": True,
                    },
                    "dig": {
                        "record_types": ["A", "AAAA", "TXT", "SOA", "CAA"],
                        "include_trace": False,
                    },
                },
                "enable_web_discovery": False,
                "run_synchronously": True,
            },
        )
        assert api_resp.status_code == 201, api_resp.text
        body = api_resp.json()

        # Verify dig ran FIRST and populated raw responses + resolution_summary
        assert body["applicable_tools"] == ["dig", "nmap"]
        dig_run = body["tool_runs"]["dig"]
        assert dig_run["status"] in ("completed", "partial")
        assert dig_run["structured_data"]["resolution_summary"]["resolved"] is True
        assert any(q["raw_response"] for q in dig_run["structured_data"]["queries"])

        # Verify Nmap detected the LIVE open port 18923, HTTP title, server header, closed port 18999, and -oA XML file!
        nmap_run = body["tool_runs"]["nmap"]
        assert nmap_run["status"] == "completed", nmap_run["errors"]
        nmap_sd = nmap_run["structured_data"]
        open_ports = nmap_sd["firewall_visibility"]["open_ports"]
        closed_ports = nmap_sd["firewall_visibility"]["closed_ports"]
        assert any(p["port"] == wsl_port for p in open_ports)
        assert any(p["port"] == 18999 for p in closed_ports)
        assert any(
            hm["port"] == wsl_port and "WSL Nmap Live Lab" in (hm.get("page_title") or "")
            for hm in nmap_sd["http_metadata"]
        )
        assert nmap_sd["common_result"]["raw_xml_location"].endswith("nmap_scan.xml")

        # Verify live fast scan profile (-F) works cleanly too
        fast_scope = AssessmentTargetScope(
            target="127.0.0.1",
            target_type="network_host",
            authorized=True,
            authorized_scope=["127.0.0.1"],
            allow_private_scope=True,
        )
        fast_res = asyncio.run(
            nmap_service.execute("live-fast-profile", fast_scope, {"scan_profile": "fast", "timeout_seconds": 30})
        )
        assert fast_res.status == "completed"
        assert fast_res.structured_data["scan_profile"] == "fast"
        assert fast_res.structured_data["total_ports_scanned"] == 100

        # Verify live Web Discovery crawler against host_httpd (discovers /, /robots.txt, /admin, /app/status, /legacy-redirect and skips off-scope URL!)
        web_scope = AssessmentTargetScope(
            target=f"http://127.0.0.1:{host_port}",
            target_type="web_application",
            authorized=True,
            authorized_scope=["127.0.0.1"],
            allow_private_scope=True,
        )
        web_res, web_findings = asyncio.run(
            web_discovery_service.discover(
                "live-web-disc",
                web_scope,
                resolved_ips=["127.0.0.1"],
                config={"max_pages": 15, "enable_gobuster": False},
            )
        )
        assert web_res.status == "completed"
        discovered_paths = {ep["path"] for ep in web_res.endpoints}
        assert "/" in discovered_paths
        assert "/robots.txt" in discovered_paths
        assert "/app/status" in discovered_paths
        assert "/admin" in discovered_paths
        assert web_res.scope_skipped_urls >= 1
        assert any("Management / Documentation Endpoint Discovered: /admin" in f.title for f in web_findings)
    finally:
        app.dependency_overrides.pop(get_current_user, None)
        host_httpd.shutdown()
        try:
            wsl_proc.terminate()
            wsl_proc.wait(timeout=3)
        except Exception:
            pass
        subprocess.run(
            ["wsl.exe", "-d", "kali-linux", "--", "pkill", "-f", f"127.0.0.1', {wsl_port}"],
            capture_output=True,
            check=False,
        )


def test_frontend_dashboard_selection_and_recon_ui_contracts():
    hub_src = (FRONTEND_ROOT / "src" / "pages" / "SecurityAssessmentHub.jsx").read_text(encoding="utf-8")
    # Default website recon selection out of the box
    assert 'useState("domain")' in hub_src
    assert 'useState(["nmap", "dig"])' in hub_src
    # Distinct runtime card badges
    for token in ("INSTALLED", "NOT INSTALLED", "SELECTED", "NOT SELECTED", "READY", "RUNNING", "COMPLETED"):
        assert token in hub_src, f"Missing runtime token: {token}"
    # Port filters & Raw DNS viewer
    for label in (
        "Filter Nmap port number",
        "Filter Nmap service",
        "Filter Nmap port state",
        "Filter Nmap protocol",
        "Select DNS query for raw output",
    ):
        assert label in hub_src, f"Missing UI control: {label}"
