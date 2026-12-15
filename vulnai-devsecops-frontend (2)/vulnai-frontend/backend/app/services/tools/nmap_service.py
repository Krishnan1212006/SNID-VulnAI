"""
Nmap Network Reconnaissance & Firewall Visibility Adapter (nmap_service).

Capabilities (for explicitly authorised targets only):
- Host discovery & reachability reason inspection
- TCP port discovery (--top-ports or validated port list)
- Service and version detection (-sV)
- OS detection (-O) strictly when permitted by scope and runtime privileges
- HTTP and TLS metadata collection (http-title, http-server-header, http-security-headers, ssl-cert)
- Firewall visibility assessment from scanner vantage point (open, closed, filtered,
  open|filtered, unfiltered, Nmap packet reasons, reachable services)
- Primary machine-readable format: Nmap XML (-oX -)

Strict Defensive Boundaries:
- Never claims firewall bypass; never uses fragmentation, decoys, spoofing, or evasion flags.
- Never executes destructive, brute-force, exploit, or DoS NSE scripts.
- Uses explicit subprocess argument arrays (shell=False).
"""

from __future__ import annotations

import asyncio
import re
import shutil
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from app.core.config import settings
from app.schemas.assessment import (
    AssessmentFinding,
    AssessmentTargetScope,
    FirewallVisibilityReport,
    NmapPortObservation,
    ToolAvailabilityStatus,
    ToolExecutionResult,
)
from app.services.mitre_attack import map_finding_to_mitre
from app.services.tools.base import (
    BaseToolAdapter,
    ToolInputValidationError,
    build_finding_id,
    compute_severity_distribution,
)

_PORT_SPEC_RE = re.compile(r"^\d{1,5}(?:-\d{1,5})?(?:,\d{1,5}(?:-\d{1,5})?)*$")
_VERSION_RE = re.compile(r"Nmap version\s+([0-9][0-9A-Za-z._-]*)", re.IGNORECASE)

APPROVED_WEB_SCRIPTS = (
    "http-title",
    "http-server-header",
    "http-security-headers",
    "ssl-cert",
)

SENSITIVE_EXPOSED_SERVICES: Dict[int, Tuple[str, str, str, str]] = {
    21: ("FTP Cleartext Service", "Medium", "CWE-319", "Replace plain FTP with SFTP or FTPS and restrict access."),
    23: ("Telnet Cleartext Service", "High", "CWE-319", "Disable Telnet immediately and migrate administrative access to SSH."),
    139: ("NetBIOS Session Service Exposed", "High", "CWE-200", "Block TCP/139 at perimeter and host firewalls."),
    445: ("SMB File Sharing Service Exposed", "High", "CWE-200", "Restrict SMB (TCP/445) strictly to segmented internal networks/VPN."),
    1433: ("MSSQL Database Port Exposed", "Medium", "CWE-200", "Place database listener behind private subnet ACLs; never expose directly."),
    3306: ("MySQL Database Port Exposed", "Medium", "CWE-200", "Bind database listener to private interface and enforce firewall allowlists."),
    3389: ("RDP Remote Desktop Exposed", "Medium", "CWE-200", "Require VPN/Zero-Trust gateway before RDP and enable Network Level Authentication."),
    5432: ("PostgreSQL Database Port Exposed", "Medium", "CWE-200", "Restrict PostgreSQL port 5432 to authorized application tiers only."),
    5900: ("VNC Remote Framebuffer Exposed", "High", "CWE-319", "Tunnel VNC over SSH/VPN and disable direct network exposure."),
    6379: ("Redis Service Port Exposed", "High", "CWE-200", "Bind Redis to localhost/private VLAN, enable TLS and ACL authentication."),
    27017: ("MongoDB Service Port Exposed", "High", "CWE-200", "Restrict MongoDB network binding and enforce SCRAM authentication."),
}


def parse_nmap_xml(xml_text: str, fallback_target: str = "") -> Dict[str, Any]:
    """
    Deterministically parse Nmap XML (-oX) output into structured host, port,
    service, script, OS, and FirewallVisibilityReport objects.
    """
    cleaned = (xml_text or "").strip()
    if not cleaned:
        raise ValueError("Empty Nmap XML output.")

    # Guard against XML entity expansion (Billion Laughs / XXE) before slicing
    if "<!ENTITY" in cleaned.upper():
        raise ValueError("Refusing to parse XML containing <!ENTITY declarations.")

    # Extract <nmaprun ...>...</nmaprun> if wrapper text surrounds stdout
    start_idx = cleaned.find("<nmaprun")
    end_idx = cleaned.rfind("</nmaprun>")
    if start_idx != -1 and end_idx != -1:
        cleaned = cleaned[start_idx : end_idx + len("</nmaprun>")]

    root = ET.fromstring(cleaned)
    scanner_version = root.attrib.get("version", "")
    args_recorded = root.attrib.get("args", "")

    hosts_parsed: List[Dict[str, Any]] = []
    open_ports: List[NmapPortObservation] = []
    closed_ports: List[NmapPortObservation] = []
    filtered_ports: List[NmapPortObservation] = []
    open_filtered_ports: List[NmapPortObservation] = []
    unfiltered_ports: List[NmapPortObservation] = []
    extra_port_counts: Dict[str, int] = {}
    reasons_summary: Dict[str, int] = {}
    reachable_services: List[Dict[str, Any]] = []
    os_matches: List[Dict[str, Any]] = []

    host_state = "down"
    host_reason = "no-response"
    resolved_addresses: List[str] = []
    hostnames: List[str] = []

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        if status_el is not None:
            host_state = status_el.attrib.get("state", host_state)
            host_reason = status_el.attrib.get("reason", host_reason)

        addrs = []
        for addr_el in host_el.findall("address"):
            addr_val = addr_el.attrib.get("addr", "")
            addr_type = addr_el.attrib.get("addrtype", "ipv4")
            if addr_val and addr_type in ("ipv4", "ipv6"):
                addrs.append(addr_val)
                if addr_val not in resolved_addresses:
                    resolved_addresses.append(addr_val)

        hnames = []
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            for hn_el in hostnames_el.findall("hostname"):
                hn_val = hn_el.attrib.get("name", "")
                if hn_val:
                    hnames.append(hn_val)
                    if hn_val not in hostnames:
                        hostnames.append(hn_val)

        ports_el = host_el.find("ports")
        if ports_el is not None:
            for extra_el in ports_el.findall("extraports"):
                st = extra_el.attrib.get("state", "unknown").lower()
                try:
                    cnt = int(extra_el.attrib.get("count", "0"))
                except ValueError:
                    cnt = 0
                extra_port_counts[st] = extra_port_counts.get(st, 0) + cnt
                for er_el in extra_el.findall("extrareasons"):
                    r_name = er_el.attrib.get("reason", "unknown")
                    try:
                        r_cnt = int(er_el.attrib.get("count", "0"))
                    except ValueError:
                        r_cnt = 0
                    reasons_summary[r_name] = reasons_summary.get(r_name, 0) + r_cnt

            for port_el in ports_el.findall("port"):
                proto = port_el.attrib.get("protocol", "tcp").lower()
                try:
                    port_id = int(port_el.attrib.get("portid", "0"))
                except ValueError:
                    continue

                state_el = port_el.find("state")
                p_state = (state_el.attrib.get("state", "unknown") if state_el is not None else "unknown").lower()
                p_reason = state_el.attrib.get("reason", "") if state_el is not None else ""
                p_ttl_raw = state_el.attrib.get("reason_ttl") if state_el is not None else None
                p_ttl = int(p_ttl_raw) if p_ttl_raw and p_ttl_raw.isdigit() else None

                if p_reason:
                    reasons_summary[p_reason] = reasons_summary.get(p_reason, 0) + 1

                svc_el = port_el.find("service")
                svc_name = svc_el.attrib.get("name", "") if svc_el is not None else ""
                product = svc_el.attrib.get("product", "") if svc_el is not None else ""
                version = svc_el.attrib.get("version", "") if svc_el is not None else ""
                extrainfo = svc_el.attrib.get("extrainfo", "") if svc_el is not None else ""
                cpes = [cpe_el.text.strip() for cpe_el in (svc_el.findall("cpe") if svc_el is not None else []) if cpe_el.text]

                scripts_map: Dict[str, str] = {}
                for scr_el in port_el.findall("script"):
                    s_id = scr_el.attrib.get("id", "")
                    s_out = scr_el.attrib.get("output", "")
                    if s_id:
                        scripts_map[s_id] = s_out.strip()

                obs = NmapPortObservation(
                    port=port_id,
                    protocol=proto,
                    state=p_state,
                    reason=p_reason,
                    reason_ttl=p_ttl,
                    service=svc_name,
                    product=product,
                    version=version,
                    extrainfo=extrainfo,
                    cpe=cpes,
                    scripts=scripts_map,
                )

                if p_state == "open":
                    open_ports.append(obs)
                    reachable_services.append(
                        {
                            "port": port_id,
                            "protocol": proto,
                            "service": svc_name or "unknown",
                            "product": product,
                            "version": version,
                            "reason": p_reason,
                            "scripts": scripts_map,
                        }
                    )
                elif p_state == "closed":
                    closed_ports.append(obs)
                elif p_state == "filtered":
                    filtered_ports.append(obs)
                elif p_state == "open|filtered":
                    open_filtered_ports.append(obs)
                elif p_state == "unfiltered":
                    unfiltered_ports.append(obs)

        os_el = host_el.find("os")
        if os_el is not None:
            for osmatch_el in os_el.findall("osmatch"):
                name = osmatch_el.attrib.get("name", "")
                acc = osmatch_el.attrib.get("accuracy", "0")
                if name:
                    os_matches.append(
                        {
                            "name": name,
                            "accuracy": int(acc) if acc.isdigit() else 0,
                        }
                    )

        hosts_parsed.append(
            {
                "state": host_state,
                "reason": host_reason,
                "addresses": addrs,
                "hostnames": hnames,
            }
        )

    runstats_el = root.find("runstats/finished")
    elapsed = 0.0
    summary_text = ""
    if runstats_el is not None:
        summary_text = runstats_el.attrib.get("summary", "")
        try:
            elapsed = float(runstats_el.attrib.get("elapsed", "0"))
        except ValueError:
            elapsed = 0.0

    firewall_report = FirewallVisibilityReport(
        host_state=host_state,
        host_reason=host_reason,
        open_ports=open_ports,
        closed_ports=closed_ports,
        filtered_ports=filtered_ports,
        open_filtered_ports=open_filtered_ports,
        unfiltered_ports=unfiltered_ports,
        extra_port_counts=extra_port_counts,
        reasons_summary=reasons_summary,
        reachable_services=reachable_services,
    )

    return {
        "scanner": "nmap",
        "scanner_version": scanner_version,
        "recorded_args": args_recorded,
        "target": fallback_target or (hostnames[0] if hostnames else (resolved_addresses[0] if resolved_addresses else "")),
        "resolved_addresses": resolved_addresses,
        "hostnames": hostnames,
        "hosts": hosts_parsed,
        "os_matches": os_matches,
        "firewall_visibility": firewall_report.model_dump(),
        "elapsed_seconds": elapsed,
        "summary": summary_text,
    }


class NmapService(BaseToolAdapter):
    """Modular Nmap network reconnaissance and firewall visibility adapter."""

    tool_name = "nmap"
    supported_target_types = ("domain", "network_host", "web_application")
    default_timeout_seconds = settings.scanner_timeout_nmap

    def _binary(self) -> str:
        return settings.scanner_path_nmap or "nmap"

    def _resolve_execution_mode(self) -> Tuple[str, bool]:
        """Return (binary, use_wsl_runtime)."""
        binary = self._binary()
        if not self.runtime.uses_wsl and shutil.which(binary):
            return binary, False
        if shutil.which(binary) and not settings.scanner_path_nmap:
            return binary, False
        return binary, self.runtime.uses_wsl

    def validate_tool_config(
        self,
        normalized_host: str,
        scope: AssessmentTargetScope,
        config: Dict[str, Any],
    ) -> None:
        super().validate_tool_config(normalized_host, scope, config)

        ports = config.get("ports")
        if ports is not None:
            ports_str = str(ports).strip()
            if not _PORT_SPEC_RE.match(ports_str):
                raise ToolInputValidationError(
                    f"Invalid Nmap port specification '{ports_str}'. Use digits, commas, and ranges (e.g. '80,443,8000-8010')."
                )
            for token in ports_str.split(","):
                bounds = [int(p) for p in token.split("-")]
                if any(p < 1 or p > 65535 for p in bounds) or (len(bounds) == 2 and bounds[0] > bounds[1]):
                    raise ToolInputValidationError(f"Port number out of valid TCP range (1-65535) in '{token}'.")

        top_ports = config.get("top_ports")
        if top_ports is not None:
            try:
                tp_val = int(top_ports)
            except (TypeError, ValueError) as exc:
                raise ToolInputValidationError("top_ports must be an integer between 1 and 5000.") from exc
            if tp_val < 1 or tp_val > 5000:
                raise ToolInputValidationError("top_ports must be between 1 and 5000.")

        timing = config.get("timing_template", "T3")
        if timing not in ("T2", "T3", "T4"):
            raise ToolInputValidationError("Only non-disruptive timing templates T2, T3, or T4 are permitted.")

    async def check_availability(self) -> ToolAvailabilityStatus:
        binary, use_wsl = self._resolve_execution_mode()
        res, _ = await self.run_safe_command([binary, "--version"], use_wsl_runtime=use_wsl, timeout=15)
        stdout, stderr = self.decode_result_streams(res)
        combined = f"{stdout}\n{stderr}".strip()
        match = _VERSION_RE.search(combined)
        available = res.status == "completed" and match is not None
        return ToolAvailabilityStatus(
            tool_name="nmap",
            available=available,
            version=match.group(1) if match else None,
            runtime=f"wsl:{self.runtime.distribution}" if use_wsl else "host",
            binary_or_module=binary,
            install_command="sudo apt update && sudo apt install -y nmap",
            status_message="Nmap ready" if available else (res.error or stderr or "Nmap binary not available"),
        )

    async def _has_raw_socket_privilege(self, use_wsl: bool) -> bool:
        """Check if scanner runtime executes as UID 0 (required for -sS / -O)."""
        res, _ = await self.run_safe_command(["id", "-u"], use_wsl_runtime=use_wsl, timeout=5)
        stdout, _ = self.decode_result_streams(res)
        return res.status == "completed" and stdout.strip() == "0"

    def build_nmap_argv(
        self,
        target_host: str,
        scope: AssessmentTargetScope,
        config: Dict[str, Any],
        *,
        privileged: bool,
    ) -> Tuple[List[str], List[str]]:
        """Build safe Nmap CLI argument array producing XML to stdout (-oX -)."""
        binary = self._binary()
        notes: List[str] = []
        timing = str(config.get("timing_template", "T3"))
        service_detection = bool(config.get("service_detection", True))
        web_metadata = bool(config.get("collect_web_metadata", True))

        scan_flag = "-sS" if privileged else "-sT"
        if not privileged:
            notes.append("Unprivileged runtime detected: using TCP connect scan (-sT) instead of SYN scan (-sS).")

        argv: List[str] = [binary, scan_flag]
        if service_detection:
            argv.append("-sV")
            version_intensity = config.get("version_intensity")
            if version_intensity is not None:
                vi = max(0, min(9, int(version_intensity)))
                argv.extend(["--version-intensity", str(vi)])

        if scope.enable_os_detection:
            if privileged:
                argv.append("-O")
            else:
                notes.append("OS detection (-O) skipped because runtime lacks raw-socket root privileges.")

        argv.extend(["-Pn", "-n", f"-{timing}", "--reason"])

        ports_spec = config.get("ports")
        if ports_spec:
            argv.extend(["-p", str(ports_spec).strip()])
        else:
            top_ports = int(config.get("top_ports", 100))
            argv.extend(["--top-ports", str(top_ports)])

        if web_metadata:
            argv.extend(["--script", ",".join(APPROVED_WEB_SCRIPTS)])

        argv.extend(["-oX", "-", "--", target_host])
        return argv, notes

    def _normalize_findings(
        self,
        assessment_id: str,
        target: str,
        parsed: Dict[str, Any],
        evidence_rel_path: str,
    ) -> List[AssessmentFinding]:
        findings: List[AssessmentFinding] = []
        fw = parsed.get("firewall_visibility", {})
        open_ports: List[Dict[str, Any]] = fw.get("open_ports", [])
        filtered_ports: List[Dict[str, Any]] = fw.get("filtered_ports", [])
        extra_counts: Dict[str, int] = fw.get("extra_port_counts", {})
        reasons_summary: Dict[str, int] = fw.get("reasons_summary", {})
        vantage_note = fw.get("scanner_position_note", "")

        # 1. Firewall & Perimeter Visibility Summary Finding
        total_filtered = len(filtered_ports) + int(extra_counts.get("filtered", 0))
        total_closed = len(fw.get("closed_ports", [])) + int(extra_counts.get("closed", 0))
        total_open_filtered = len(fw.get("open_filtered_ports", [])) + int(extra_counts.get("open|filtered", 0))

        mitre_disc = map_finding_to_mitre(
            {"title": "Network Service Discovery", "category": "Reconnaissance", "tool": "nmap"}
        )
        findings.append(
            AssessmentFinding(
                finding_id=build_finding_id(assessment_id, "nmap", f"firewall-visibility:{target}"),
                assessment_id=assessment_id,
                target=target,
                tool_name="nmap",
                title=f"Firewall & Network Visibility Posture ({len(open_ports)} open, {total_filtered} filtered, {total_closed} closed)",
                description=(
                    f"From the scanner's network position, Nmap observed {len(open_ports)} open port(s), "
                    f"{total_filtered} filtered port(s), {total_open_filtered} open|filtered port(s), "
                    f"and {total_closed} closed port(s). {vantage_note}"
                ),
                category="Network & Firewall Visibility",
                severity="Informational",
                confidence="High",
                confidence_score=95,
                evidence={
                    "host_state": fw.get("host_state"),
                    "host_reason": fw.get("host_reason"),
                    "open_count": len(open_ports),
                    "filtered_count": total_filtered,
                    "closed_count": total_closed,
                    "open_filtered_count": total_open_filtered,
                    "reasons_summary": reasons_summary,
                    "scanner_position_note": vantage_note,
                    "xml_evidence_file": evidence_rel_path,
                },
                affected_component=target,
                cwe_cve_references=[],
                owasp_mapping="A05:2021 - Security Misconfiguration",
                mitre_attack_mapping=mitre_disc,
                reproduction_steps=[
                    f"Run authorized XML scan from same network segment: nmap -sV -Pn -n -T3 --reason {target}",
                    "Compare observed open/filtered/closed port states against intended firewall policy.",
                ],
                potential_impact=(
                    "Reachable network services expand the external or internal attack surface visible from this network segment."
                ),
                remediation=(
                    "Verify that only intended services are reachable from this network zone. "
                    "Correlate external Nmap observations with host firewall rules or run an authorized internal scan for complete visibility."
                ),
                validation_status="Informational",
            )
        )

        # 2. Per-open-port reachability, sensitive exposure, and HTTP/TLS NSE script analysis
        for p in open_ports:
            port_num = int(p.get("port", 0))
            proto = p.get("protocol", "tcp")
            svc = p.get("service") or "unknown"
            product = p.get("product") or ""
            version = p.get("version") or ""
            reason = p.get("reason") or "syn-ack"
            scripts: Dict[str, str] = p.get("scripts") or {}
            banner = " ".join(part for part in (svc, product, version) if part).strip()
            comp = f"{target}:{port_num}/{proto}"

            if port_num in SENSITIVE_EXPOSED_SERVICES:
                s_title, s_sev, s_cwe, s_rem = SENSITIVE_EXPOSED_SERVICES[port_num]
                findings.append(
                    AssessmentFinding(
                        finding_id=build_finding_id(assessment_id, "nmap", f"sensitive-port:{port_num}:{proto}"),
                        assessment_id=assessment_id,
                        target=target,
                        tool_name="nmap",
                        title=f"{s_title} ({port_num}/{proto})",
                        description=(
                            f"Port {port_num}/{proto} ({banner}) responded as OPEN (reason: {reason}) "
                            "from the scanner's network vantage point."
                        ),
                        category="Exposed Network Service",
                        severity=s_sev,
                        confidence="High",
                        confidence_score=92,
                        evidence={
                            "port": port_num,
                            "protocol": proto,
                            "state": "open",
                            "reason": reason,
                            "service": svc,
                            "product": product,
                            "version": version,
                            "cpe": p.get("cpe", []),
                        },
                        affected_component=comp,
                        cwe_cve_references=[s_cwe],
                        owasp_mapping="A05:2021 - Security Misconfiguration",
                        mitre_attack_mapping=mitre_disc,
                        reproduction_steps=[
                            f"Confirm listener exposure on {comp} via Nmap service probe (-sV -p {port_num}).",
                            "Check perimeter/host firewall rules and daemon bind address.",
                        ],
                        potential_impact=(
                            f"Direct network reachability of {svc.upper()} increases risk of unauthorized access, "
                            "credential interception, or protocol-level abuse."
                        ),
                        remediation=s_rem,
                        validation_status="Confirmed",
                    )
                )
            else:
                findings.append(
                    AssessmentFinding(
                        finding_id=build_finding_id(assessment_id, "nmap", f"open-port:{port_num}:{proto}"),
                        assessment_id=assessment_id,
                        target=target,
                        tool_name="nmap",
                        title=f"Reachable Network Service on Port {port_num}/{proto} ({banner})",
                        description=(
                            f"TCP/IP service '{banner}' is open and reachable on {comp} (Nmap reason: {reason})."
                        ),
                        category="Service Enumeration",
                        severity="Informational",
                        confidence="High",
                        confidence_score=95,
                        evidence={
                            "port": port_num,
                            "protocol": proto,
                            "reason": reason,
                            "service": svc,
                            "product": product,
                            "version": version,
                            "scripts": scripts,
                        },
                        affected_component=comp,
                        cwe_cve_references=[],
                        owasp_mapping=None,
                        mitre_attack_mapping=mitre_disc,
                        reproduction_steps=[f"Run: nmap -sV -Pn -n -p {port_num} {target}"],
                        potential_impact="Informational asset inventory observation; verify service version is maintained.",
                        remediation="Ensure service is business-required, patched, and restricted to authorized clients.",
                        validation_status="Informational",
                    )
                )

            # Analyze http-security-headers NSE output when present
            sec_hdr_out = scripts.get("http-security-headers", "")
            if sec_hdr_out:
                lower_hdr = sec_hdr_out.lower()
                missing_headers = []
                if "strict_transport_security" not in lower_hdr and "strict-transport-security" not in lower_hdr and port_num in (443, 8443):
                    missing_headers.append("Strict-Transport-Security")
                if "x_frame_options" not in lower_hdr and "x-frame-options" not in lower_hdr and "frame-ancestors" not in lower_hdr:
                    missing_headers.append("X-Frame-Options / CSP frame-ancestors")
                if "x_content_type_options" not in lower_hdr and "x-content-type-options" not in lower_hdr:
                    missing_headers.append("X-Content-Type-Options")

                if missing_headers:
                    findings.append(
                        AssessmentFinding(
                            finding_id=build_finding_id(assessment_id, "nmap", f"http-sec-headers:{port_num}"),
                            assessment_id=assessment_id,
                            target=target,
                            tool_name="nmap",
                            title=f"Missing HTTP Security Headers on Port {port_num}/{proto}",
                            description=(
                                f"Nmap http-security-headers script did not observe: {', '.join(missing_headers)}."
                            ),
                            category="HTTP Security Hardening",
                            severity="Low",
                            confidence="Medium",
                            confidence_score=78,
                            evidence={
                                "port": port_num,
                                "missing_headers": missing_headers,
                                "script_output": sec_hdr_out,
                            },
                            affected_component=comp,
                            cwe_cve_references=["CWE-693"],
                            owasp_mapping="A05:2021 - Security Misconfiguration",
                            mitre_attack_mapping=map_finding_to_mitre(
                                {"title": "Missing Security Headers", "category": "Security Misconfiguration"}
                            ),
                            reproduction_steps=[
                                f"Run: nmap -Pn -n -p {port_num} --script http-security-headers {target}"
                            ],
                            potential_impact="Browser-based defense-in-depth protections (clickjacking/MIME-sniffing/HSTS) are reduced.",
                            remediation=f"Configure the web server or reverse proxy on port {port_num} to emit {', '.join(missing_headers)}.",
                            validation_status="Potential",
                        )
                    )

            # Analyze ssl-cert NSE output for expired certificates
            ssl_out = scripts.get("ssl-cert", "")
            if ssl_out:
                na_match = re.search(r"Not valid after:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})", ssl_out, re.IGNORECASE)
                if na_match:
                    try:
                        exp_dt = datetime.strptime(na_match.group(1), "%Y-%m-%d").replace(tzinfo=timezone.utc)
                        if exp_dt < datetime.now(timezone.utc):
                            findings.append(
                                AssessmentFinding(
                                    finding_id=build_finding_id(assessment_id, "nmap", f"expired-tls:{port_num}"),
                                    assessment_id=assessment_id,
                                    target=target,
                                    tool_name="nmap",
                                    title=f"Expired TLS Certificate on Port {port_num}/{proto}",
                                    description=f"Nmap ssl-cert script reported certificate validity ended on {na_match.group(1)}.",
                                    category="Cryptographic Failures",
                                    severity="Medium",
                                    confidence="High",
                                    confidence_score=93,
                                    evidence={"port": port_num, "not_valid_after": na_match.group(1), "ssl_cert": ssl_out},
                                    affected_component=comp,
                                    cwe_cve_references=["CWE-298"],
                                    owasp_mapping="A02:2021 - Cryptographic Failures",
                                    mitre_attack_mapping=map_finding_to_mitre(
                                        {"title": "Expired TLS Certificate", "category": "Cryptographic Failures"}
                                    ),
                                    reproduction_steps=[f"Run: nmap -Pn -n -p {port_num} --script ssl-cert {target}"],
                                    potential_impact="Clients cannot establish trusted TLS validation, encouraging insecure certificate bypasses.",
                                    remediation="Renew and deploy a valid CA-signed TLS certificate and automate ACME renewal.",
                                    validation_status="Confirmed",
                                )
                            )
                    except ValueError:
                        pass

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

        target_host = self.validate_scope_and_target(scope, cfg)

        avail = await self.check_availability()
        if not avail.available:
            return ToolExecutionResult(
                tool_name="nmap",
                assessment_id=assessment_id,
                target=target_host,
                status="unavailable",
                version=None,
                started_at=started_iso,
                finished_at=self.utc_now_iso(),
                duration_seconds=round(time.perf_counter() - t0, 3),
                progress=0,
                errors=[avail.status_message or "Nmap is not installed."],
            )

        _, use_wsl = self._resolve_execution_mode()
        privileged = await self._has_raw_socket_privilege(use_wsl)
        argv, runtime_notes = self.build_nmap_argv(target_host, scope, cfg, privileged=privileged)

        timeout_sec = float(cfg.get("timeout_seconds") or self.default_timeout_seconds)
        cmd_res, redacted_argv = await self.run_safe_command(
            argv,
            use_wsl_runtime=use_wsl,
            timeout=timeout_sec,
            cancel_event=cancel_event,
        )
        stdout_text, stderr_text = self.decode_result_streams(cmd_res)

        evidence_files: List[str] = []
        errors: List[str] = []

        if cmd_res.status in ("cancelled", "timed_out"):
            if stdout_text:
                evidence_files.append(self.write_evidence_file(assessment_id, "nmap_partial.xml", stdout_text))
            return ToolExecutionResult(
                tool_name="nmap",
                assessment_id=assessment_id,
                target=target_host,
                status=cmd_res.status,
                version=avail.version,
                started_at=started_iso,
                finished_at=self.utc_now_iso(),
                duration_seconds=round(time.perf_counter() - t0, 3),
                progress=0,
                commands_executed=[redacted_argv],
                evidence_files=evidence_files,
                errors=[cmd_res.error or f"Nmap {cmd_res.status}"],
            )

        if "<nmaprun" not in stdout_text:
            if stderr_text:
                errors.append(stderr_text)
            elif cmd_res.error:
                errors.append(cmd_res.error)
            else:
                errors.append("Nmap did not produce XML output.")
            return ToolExecutionResult(
                tool_name="nmap",
                assessment_id=assessment_id,
                target=target_host,
                status="failed",
                version=avail.version,
                started_at=started_iso,
                finished_at=self.utc_now_iso(),
                duration_seconds=round(time.perf_counter() - t0, 3),
                progress=100,
                commands_executed=[redacted_argv],
                errors=errors,
            )

        xml_rel = self.write_evidence_file(assessment_id, "nmap_scan.xml", stdout_text)
        evidence_files.append(xml_rel)

        try:
            parsed = parse_nmap_xml(stdout_text, fallback_target=target_host)
        except Exception as exc:
            return ToolExecutionResult(
                tool_name="nmap",
                assessment_id=assessment_id,
                target=target_host,
                status="failed",
                version=avail.version,
                started_at=started_iso,
                finished_at=self.utc_now_iso(),
                duration_seconds=round(time.perf_counter() - t0, 3),
                progress=100,
                commands_executed=[redacted_argv],
                evidence_files=evidence_files,
                errors=[f"Failed to parse Nmap XML output: {exc}"],
            )

        parsed["runtime_notes"] = runtime_notes
        parsed_rel = self.write_evidence_file(assessment_id, "nmap_parsed.json", parsed)
        evidence_files.append(parsed_rel)

        findings = self._normalize_findings(assessment_id, target_host, parsed, xml_rel)
        if stderr_text and cmd_res.status != "completed":
            errors.append(stderr_text)

        return ToolExecutionResult(
            tool_name="nmap",
            assessment_id=assessment_id,
            target=target_host,
            status="completed" if not errors else "partial",
            version=avail.version or parsed.get("scanner_version"),
            started_at=started_iso,
            finished_at=self.utc_now_iso(),
            duration_seconds=round(time.perf_counter() - t0, 3),
            progress=100,
            commands_executed=[redacted_argv],
            findings=findings,
            severity_distribution=compute_severity_distribution(findings),
            structured_data=parsed,
            evidence_files=evidence_files,
            errors=errors,
        )


nmap_service = NmapService()
