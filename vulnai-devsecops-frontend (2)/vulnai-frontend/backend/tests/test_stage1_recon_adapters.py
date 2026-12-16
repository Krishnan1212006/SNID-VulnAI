"""
Stage 1 Verification Suite:
- 20-Field AssessmentFinding normalisation, severity/confidence separation, CVE validation & redaction
- ScopeAuthorizationGuard allowlist, scope, SSRF, shell/flag injection, and path traversal protections
- NmapService XML parsing, firewall visibility breakdown, input validation, timeout & cancellation
- DigService DNS/DNSSEC/trace/AXFR output parsing, error resilience, and opt-in AXFR enforcement
- Controlled local loopback integration test using live WSL Kali Nmap & dig binaries
"""

from __future__ import annotations

import asyncio
import pytest
from pydantic import ValidationError

from app.core.config import settings
from app.schemas.assessment import (
    AssessmentFinding,
    AssessmentTargetScope,
    ToolAvailabilityStatus,
    normalize_confidence,
    normalize_severity,
)
from app.services.scanner_runtime import CommandResult
from app.services.tools import (
    DigService,
    NmapService,
    ScopeAuthorizationError,
    ScopeAuthorizationGuard,
    ToolInputValidationError,
    dig_service,
    nmap_service,
    parse_dig_output,
    parse_dig_trace_output,
    parse_nmap_xml,
)


SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT -sV -Pn -n -T3 --reason -p 23,80,443,8080,8443,9000 -oX - -- 192.0.2.10" start="1700000000" version="7.991">
  <host starttime="1700000000" endtime="1700000005">
    <status state="up" reason="user-set" reason_ttl="0"/>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <hostnames>
      <hostname name="app.authorized-lab.test" type="user"/>
    </hostnames>
    <ports>
      <extraports state="filtered" count="994">
        <extrareasons reason="no-response" count="990"/>
        <extrareasons reason="admin-prohibited" count="4"/>
      </extraports>
      <port protocol="tcp" portid="23">
        <state state="open" reason="syn-ack" reason_ttl="64"/>
        <service name="telnet" product="Linux telnetd" version="0.17"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack" reason_ttl="64"/>
        <service name="http" product="nginx" version="1.24.0"/>
        <script id="http-title" output="Authorized Lab Portal"/>
        <script id="http-security-headers" output="Cache_Control: Header: Cache-Control: no-store"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack" reason_ttl="64"/>
        <service name="https" product="nginx" version="1.24.0"/>
        <script id="ssl-cert" output="Subject: commonName=app.authorized-lab.test&#xa;Not valid before: 2022-01-01T00:00:00&#xa;Not valid after:  2023-01-01T00:00:00"/>
      </port>
      <port protocol="tcp" portid="8080">
        <state state="closed" reason="conn-refused" reason_ttl="64"/>
        <service name="http-proxy"/>
      </port>
      <port protocol="tcp" portid="8443">
        <state state="open|filtered" reason="no-response" reason_ttl="0"/>
        <service name="https-alt"/>
      </port>
      <port protocol="tcp" portid="9000">
        <state state="unfiltered" reason="reset" reason_ttl="64"/>
        <service name="cslistener"/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 6.1 - 6.6" accuracy="96"/>
    </os>
  </host>
  <runstats>
    <finished time="1700000005" timestr="Wed Nov 15 00:00:05 2023" summary="Nmap done at Wed Nov 15; 1 IP address (1 host up) scanned in 5.12 seconds" elapsed="5.12" exit="success"/>
  </runstats>
</nmaprun>
"""

SAMPLE_DIG_A_DNSSEC = """; <<>> DiG 9.20.31-1-Debian <<>> +dnssec authorized-lab.test A
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 41822
;; flags: qr rd ra ad; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags: do; udp: 1232
;; QUESTION SECTION:
;authorized-lab.test.		IN	A

;; ANSWER SECTION:
authorized-lab.test.	300	IN	A	192.0.2.10
authorized-lab.test.	300	IN	RRSIG	A 13 2 300 20270101000000 20261201000000 34505 authorized-lab.test. dGVzdHNpZ25hdHVyZQ==

;; Query time: 12 msec
;; SERVER: 192.0.2.53#53(192.0.2.53) (UDP)
;; WHEN: Tue Dec 15 11:00:00 IST 2026
;; MSG SIZE  rcvd: 176
"""

SAMPLE_DIG_EMPTY_CAA = """; <<>> DiG 9.20.31-1-Debian <<>> authorized-lab.test CAA
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 12001
;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 1, ADDITIONAL: 1

;; QUESTION SECTION:
;authorized-lab.test.		IN	CAA

;; AUTHORITY SECTION:
authorized-lab.test.	600	IN	SOA	ns1.authorized-lab.test. hostmaster.authorized-lab.test. 1 3600 600 86400 600

;; SERVER: 192.0.2.53#53(192.0.2.53) (UDP)
"""

SAMPLE_DIG_TRACE = """; <<>> DiG 9.20.31-1-Debian <<>> +trace authorized-lab.test
.			518400	IN	NS	a.root-servers.net.
;; Received 525 bytes from 192.0.2.53#53(192.0.2.53) in 4 ms

test.			172800	IN	NS	ns1.nic.test.
test.			86400	IN	DS	12345 8 2 ABCDEF123456
;; Received 610 bytes from 198.41.0.4#53(a.root-servers.net) in 18 ms

authorized-lab.test.	300	IN	A	192.0.2.10
;; Received 88 bytes from 192.0.2.2#53(ns1.authorized-lab.test) in 9 ms
"""


# ---------------------------------------------------------------------------
# 1. Unified 20-Field Finding Normalisation, Severity/Confidence & Redaction
# ---------------------------------------------------------------------------

def test_assessment_finding_20_fields_and_independent_confidence():
    conf_level, conf_score = normalize_confidence(42)
    assert conf_level == "Low"
    assert conf_score == 42
    assert normalize_severity("critical") == "Critical"

    finding = AssessmentFinding(
        finding_id="VULNAI-NMAP-0001",
        assessment_id="assess-stage1-01",
        target="app.authorized-lab.test",
        tool_name="nmap",
        title="Exposed Legacy Service Under Investigation",
        description="Observed header Authorization: Bearer secret_jwt_token_value_123456789",
        category="Exposed Network Service",
        severity="Critical",
        confidence=conf_level,
        confidence_score=conf_score,
        evidence={"header": "Bearer super_secret_token_abcdef12345"},
        affected_component="app.authorized-lab.test:23/tcp",
        cwe_cve_references=["CWE-319", "CVE-2024-12345"],
        owasp_mapping="A02:2021 - Cryptographic Failures",
        mitre_attack_mapping={"technique_id": "T1046", "tactic": "Discovery"},
        reproduction_steps=["curl -H 'Authorization: Bearer secret_step_token_123456' https://app.authorized-lab.test"],
        potential_impact="Cleartext administrative exposure.",
        remediation="Disable cleartext listener and rotate token=my_secret_value.",
        validation_status="Potential",
        retest_status="Not Retested",
    )

    dumped = finding.model_dump()
    required_20 = {
        "finding_id", "assessment_id", "target", "tool_name", "title",
        "description", "category", "severity", "confidence", "evidence",
        "affected_component", "cwe_cve_references", "owasp_mapping",
        "mitre_attack_mapping", "reproduction_steps", "potential_impact",
        "remediation", "first_detected_at", "validation_status", "retest_status",
    }
    assert required_20.issubset(set(dumped.keys()))
    assert finding.severity == "Critical"
    assert finding.confidence == "Low"
    assert finding.confidence_score == 42
    # Secrets redacted
    assert "secret_jwt_token_value" not in finding.description
    assert "super_secret_token" not in finding.evidence["header"]
    assert "secret_step_token" not in finding.reproduction_steps[0]
    assert "my_secret_value" not in finding.remediation


def test_assessment_finding_rejects_unverified_or_fabricated_cve():
    with pytest.raises(ValidationError):
        AssessmentFinding(
            finding_id="VULNAI-TEST-BADCVE",
            assessment_id="assess-01",
            target="authorized-lab.test",
            tool_name="nmap",
            title="Test Invalid CVE Guard",
            description="Ensuring fabricated CVEs are rejected.",
            category="Validation",
            severity="Low",
            cwe_cve_references=["CVE-XXXX-9999"],
        )


# ---------------------------------------------------------------------------
# 2. ScopeAuthorizationGuard & Evidence Isolation Tests
# ---------------------------------------------------------------------------

def test_scope_guard_enforces_authorization_allowlist_and_blocks_ssrf(monkeypatch):
    # 1. Missing authorized=True
    with pytest.raises(ScopeAuthorizationError, match="authorized=True"):
        ScopeAuthorizationGuard.validate(
            AssessmentTargetScope(
                target="authorized-lab.test",
                authorized=False,
                authorized_scope=["authorized-lab.test"],
            )
        )

    # 2. Out-of-scope target rejected
    with pytest.raises(ScopeAuthorizationError, match="outside the declared authorized scope"):
        ScopeAuthorizationGuard.validate(
            AssessmentTargetScope(
                target="thirdparty.example.org",
                authorized=True,
                authorized_scope=["*.authorized-lab.test"],
            )
        )

    # 3. Unbounded wildcard scope rejected
    with pytest.raises(ScopeAuthorizationError, match="Unbounded wildcard"):
        ScopeAuthorizationGuard.validate(
            AssessmentTargetScope(
                target="authorized-lab.test",
                authorized=True,
                authorized_scope=["*"],
            )
        )

    # 4. Shell metacharacters & CLI flag injection blocked
    for malicious in ("authorized-lab.test; id", "--script=vuln", "authorized-lab.test|cat /etc/passwd"):
        with pytest.raises(ScopeAuthorizationError):
            ScopeAuthorizationGuard.validate(
                AssessmentTargetScope(
                    target=malicious,
                    authorized=True,
                    authorized_scope=[malicious],
                )
            )

    # 5. Cloud metadata IP unconditionally blocked even if private scope enabled
    with pytest.raises(ScopeAuthorizationError, match="cloud metadata"):
        ScopeAuthorizationGuard.validate(
            AssessmentTargetScope(
                target="http://169.254.169.254/latest/meta-data/",
                authorized=True,
                authorized_scope=["169.254.169.254"],
                allow_private_scope=True,
            )
        )

    # 6. Private IP blocked when allow_private_scope=False and settings.allow_private_targets=False
    monkeypatch.setattr(settings, "allow_private_targets", False)
    monkeypatch.setattr(settings, "lab_mode", False)
    with pytest.raises(ScopeAuthorizationError, match="private or loopback"):
        ScopeAuthorizationGuard.validate(
            AssessmentTargetScope(
                target="127.0.0.1",
                authorized=True,
                authorized_scope=["127.0.0.1"],
                allow_private_scope=False,
            )
        )

    # 7. Server-level ASSESSMENT_TARGET_ALLOWLIST enforced when configured
    monkeypatch.setattr(settings, "assessment_target_allowlist", "*.corp-allowed.test,127.0.0.1")
    with pytest.raises(ScopeAuthorizationError, match="ASSESSMENT_TARGET_ALLOWLIST"):
        ScopeAuthorizationGuard.validate(
            AssessmentTargetScope(
                target="api.other-domain.test",
                authorized=True,
                authorized_scope=["*.other-domain.test"],
            )
        )
    assert (
        ScopeAuthorizationGuard.validate(
            AssessmentTargetScope(
                target="https://api.corp-allowed.test/v1/chat",
                target_type="llm_endpoint",
                authorized=True,
                authorized_scope=["*.corp-allowed.test"],
            )
        )
        == "api.corp-allowed.test"
    )


def test_evidence_dir_blocks_path_traversal():
    with pytest.raises(ValueError, match="Invalid assessment_id"):
        nmap_service.get_evidence_dir("../../escape_attempt")


# ---------------------------------------------------------------------------
# 3. Nmap XML Parsing, Firewall Visibility & Adapter Execution Tests
# ---------------------------------------------------------------------------

def test_parse_nmap_xml_and_firewall_visibility():
    parsed = parse_nmap_xml(SAMPLE_NMAP_XML)
    assert parsed["scanner_version"] == "7.991"
    assert "192.0.2.10" in parsed["resolved_addresses"]
    assert parsed["os_matches"][0]["name"] == "Linux 6.1 - 6.6"

    fw = parsed["firewall_visibility"]
    assert len(fw["open_ports"]) == 3
    assert len(fw["closed_ports"]) == 1
    assert len(fw["open_filtered_ports"]) == 1
    assert len(fw["unfiltered_ports"]) == 1
    assert fw["extra_port_counts"]["filtered"] == 994
    assert fw["reasons_summary"]["syn-ack"] == 3
    assert fw["reasons_summary"]["no-response"] == 991
    assert fw["reasons_summary"]["conn-refused"] == 1
    assert "does not bypass firewalls" in fw["scanner_position_note"]

    findings = nmap_service._normalize_findings(
        "assess-nmap-unit", "app.authorized-lab.test", parsed, "scan-results/nmap.xml"
    )
    titles = [f.title for f in findings]
    assert any("Firewall & Network Visibility Posture" in t for t in titles)
    assert any("Telnet Cleartext Service" in t for t in titles)
    assert any("Missing HTTP Security Headers" in t for t in titles)
    assert any("Expired TLS Certificate" in t for t in titles)


def test_parse_nmap_xml_rejects_entity_expansion():
    malicious_xml = """<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "boom">]><nmaprun></nmaprun>"""
    with pytest.raises(ValueError, match="<!ENTITY"):
        parse_nmap_xml(malicious_xml)


def test_nmap_input_validation_and_timeout_handling(monkeypatch):
    scope = AssessmentTargetScope(
        target="192.0.2.10",
        target_type="network_host",
        authorized=True,
        authorized_scope=["192.0.2.0/24"],
    )
    with pytest.raises(ToolInputValidationError):
        nmap_service.validate_scope_and_target(scope, {"ports": "80;rm -rf /"})
    with pytest.raises(ToolInputValidationError):
        nmap_service.validate_scope_and_target(scope, {"timing_template": "T5"})

    ml_scope = AssessmentTargetScope(
        target="nids-rf-v1",
        target_type="ml_classifier",
        authorized=True,
        authorized_scope=["nids-rf-v1"],
    )
    with pytest.raises(ToolInputValidationError, match="does not apply"):
        nmap_service.validate_scope_and_target(ml_scope, {})

    # Mock timeout execution
    svc = NmapService()

    async def fake_avail():
        return ToolAvailabilityStatus(tool_name="nmap", available=True, version="7.991", runtime="wsl:kali-linux")

    async def fake_priv(_use_wsl):
        return False

    async def fake_cmd(*_args, **_kwargs):
        return CommandResult("timed_out", None, b"", b"", "Scanner exceeded safety limit", 2.0), ["nmap", "-sT"]

    monkeypatch.setattr(svc, "check_availability", fake_avail)
    monkeypatch.setattr(svc, "_has_raw_socket_privilege", fake_priv)
    monkeypatch.setattr(svc, "run_safe_command", fake_cmd)

    res = asyncio.run(svc.execute("assess-timeout-01", scope, {"ports": "80,443"}))
    assert res.status == "timed_out"
    assert res.errors


# ---------------------------------------------------------------------------
# 4. dig Output Parsing, DNSSEC, Trace & Opt-In AXFR Tests
# ---------------------------------------------------------------------------

def test_parse_dig_dnssec_empty_caa_and_trace():
    ds = parse_dig_output(SAMPLE_DIG_A_DNSSEC, "authorized-lab.test", "A")
    assert ds["dns_response"] == "NOERROR"
    assert ds["record_values"] == ["192.0.2.10"]
    assert ds["ttl"] == 300
    assert ds["nameserver"] == "192.0.2.53"
    assert ds["dnssec_info"]["ad_flag"] is True
    assert ds["dnssec_info"]["do_flag"] is True
    assert ds["dnssec_info"]["rrsig_present"] is True

    caa = parse_dig_output(SAMPLE_DIG_EMPTY_CAA, "authorized-lab.test", "CAA")
    assert caa["dns_response"] == "NOERROR"
    assert caa["query_status"] == "empty"

    tr = parse_dig_trace_output(SAMPLE_DIG_TRACE, "authorized-lab.test")
    assert tr["query_status"] == "completed"
    assert len(tr["hops"]) == 3
    assert tr["dnssec_info"]["ds_present"] is True


def test_dig_service_never_runs_axfr_unless_explicitly_authorized(monkeypatch):
    svc = DigService()
    executed_argvs = []

    async def fake_avail():
        return ToolAvailabilityStatus(tool_name="dig", available=True, version="9.20.31", runtime="wsl:kali-linux")

    async def fake_cmd(argv, **_kwargs):
        executed_argvs.append(list(argv))
        if argv[-1] == "NS":
            out = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; ANSWER SECTION:\nauthorized-lab.test. 300 IN NS ns1.authorized-lab.test.\n"
        elif argv[-1] == "CAA":
            out = SAMPLE_DIG_EMPTY_CAA
        else:
            out = SAMPLE_DIG_A_DNSSEC
        return CommandResult("completed", 0, out.encode("utf-8"), b"", None, 0.05), list(argv)

    monkeypatch.setattr(svc, "check_availability", fake_avail)
    monkeypatch.setattr(svc, "run_safe_command", fake_cmd)

    scope_no_axfr = AssessmentTargetScope(
        target="authorized-lab.test",
        target_type="domain",
        authorized=True,
        authorized_scope=["authorized-lab.test"],
        authorize_zone_transfer=False,
    )
    res_no = asyncio.run(svc.execute("assess-dig-noaxfr", scope_no_axfr, {"include_trace": False}))
    assert res_no.status == "completed"
    assert not any("AXFR" in cmd for cmd in executed_argvs)
    assert any("No DNS CAA Record" in f.title for f in res_no.findings)

    executed_argvs.clear()
    scope_with_axfr = scope_no_axfr.model_copy(update={"authorize_zone_transfer": True})
    res_yes = asyncio.run(svc.execute("assess-dig-yesaxfr", scope_with_axfr, {"include_trace": False}))
    assert res_yes.status == "completed"
    assert any("AXFR" in cmd for cmd in executed_argvs)


# ---------------------------------------------------------------------------
# 5. Live Controlled Loopback Verification (WSL Kali Nmap & dig)
# ---------------------------------------------------------------------------

def test_live_controlled_loopback_nmap_and_dig_execution():
    nmap_avail = asyncio.run(nmap_service.check_availability())
    dig_avail = asyncio.run(dig_service.check_availability())

    assert nmap_avail.available is True, f"Expected live Nmap in WSL, got: {nmap_avail}"
    assert nmap_avail.version is not None
    assert dig_avail.available is True, f"Expected live dig in WSL, got: {dig_avail}"
    assert dig_avail.version is not None

    loopback_scope = AssessmentTargetScope(
        target="127.0.0.1",
        target_type="network_host",
        authorized=True,
        authorized_scope=["127.0.0.1"],
        allow_private_scope=True,
    )

    nmap_res = asyncio.run(
        nmap_service.execute(
            "stage1-live-loopback",
            loopback_scope,
            {"ports": "80,443", "service_detection": False, "collect_web_metadata": False, "timeout_seconds": 30},
        )
    )
    assert nmap_res.status == "completed", f"Live Nmap failed: {nmap_res.errors}"
    assert "firewall_visibility" in nmap_res.structured_data
    assert len(nmap_res.findings) >= 1
    assert len(nmap_res.evidence_files) >= 2

    dig_res = asyncio.run(
        dig_service.execute(
            "stage1-live-loopback",
            loopback_scope,
            {"per_query_timeout": 5.0},
        )
    )
    assert dig_res.status in ("completed", "partial"), f"Live dig failed: {dig_res.errors}"
    assert dig_res.structured_data["total_queries"] == 1
    assert dig_res.structured_data["queries"][0]["query_type"] == "PTR"
    assert len(dig_res.findings) >= 1
