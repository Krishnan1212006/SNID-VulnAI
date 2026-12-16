"""
Nmap Website & Network Reconnaissance Adapter (nmap_service).

Implements complete, authorised website & host network reconnaissance:
A. Pre-scan Domain & IP resolution (IPv4, IPv6, CNAME chain, scope & SSRF verification, multi-IP handling)
B. Host discovery (reachability, discovery method, response reason, timestamp, -Pn support)
C. Fast port scan profile (`nmap -F`)
D. Optional Full TCP port scan profile (`nmap -p-` with controlled timing & retry limits)
E. Service and version detection (`nmap -sV` with detection method, confidence & non-fabricated outdated hints)
F. Optional OS detection (`nmap -O` storing OS family, OS version guess, confidence, limitations)
G. HTTP & HTTPS metadata (`http-title`, `http-server-header`, `http-security-headers`, `ssl-cert` with SANs)
H. Firewall visibility & optional ACK filtering check (`-sA`, never interpreting ACK unfiltered as open, zero evasion)
I. Optional Advanced scan profile (`nmap -A` requiring explicit selection & authorization, capturing traceroute)
J. XML primary structured parsing (`-oA` retaining .xml/.nmap/.gnmap + `-oX` XML parser)
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import shutil
import socket
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import dns.resolver

from app.core.config import settings
from app.core.paths import SCAN_RESULTS_ROOT
from app.schemas.assessment import (
    AssessmentFinding,
    AssessmentTargetScope,
    CommonNmapResult,
    FirewallVisibilityReport,
    NmapPortObservation,
    NmapScanProfile,
    ToolAvailabilityStatus,
    ToolExecutionResult,
)
from app.services.mitre_attack import map_finding_to_mitre
from app.services.redaction import redact_text
from app.services.tools.base import (
    BaseToolAdapter,
    CLOUD_METADATA_HOSTS,
    ScopeAuthorizationError,
    ToolInputValidationError,
    build_finding_id,
    compute_severity_distribution,
    is_private_or_loopback_host,
)

_PORT_SPEC_RE = re.compile(r"^\d{1,5}(?:-\d{1,5})?(?:,\d{1,5}(?:-\d{1,5})?)*$")
_VERSION_RE = re.compile(r"Nmap version\s+([0-9][0-9A-Za-z._-]*)", re.IGNORECASE)

APPROVED_SCAN_PROFILES = {"fast", "standard", "full_tcp", "ack_firewall", "advanced"}
APPROVED_WEB_SCRIPTS = (
    "http-title",
    "http-server-header",
    "http-security-headers",
    "ssl-cert",
)
LIKELY_WEB_PORTS = {80, 81, 443, 3000, 5000, 5173, 8000, 8008, 8080, 8081, 8443, 8888, 9000}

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

# Heuristic legacy product/version patterns flagged ONLY for manual verification (never auto-claiming CVEs)
_LEGACY_VERSION_HINTS: Tuple[Tuple[str, re.Pattern[str], str], ...] = (
    ("apache", re.compile(r"^2\.[0-2](?:\.|$)"), "Apache HTTP Server 2.0–2.2 branch is end-of-life; verify patch status."),
    ("nginx", re.compile(r"^1\.(?:[0-9]|1[0-9])(?:\.|$)"), "Older nginx 1.x release detected; verify against vendor security advisories."),
    ("openssh", re.compile(r"^[1-7]\."), "Legacy OpenSSH <8.x version banner observed; verify backported OS patches."),
    ("microsoft-iis", re.compile(r"^[5-8]\."), "Legacy Microsoft IIS version banner observed; verify OS lifecycle support."),
    ("php", re.compile(r"^[57]\."), "End-of-life PHP 5.x/7.x version string observed; verify runtime support status."),
)


def _check_outdated_service_hint(product: str, version: str, service: str) -> Optional[str]:
    if not version:
        return None
    haystack = f"{product} {service}".lower()
    ver_clean = version.strip()
    for keyword, pattern, message in _LEGACY_VERSION_HINTS:
        if keyword in haystack and pattern.search(ver_clean):
            return message
    return None


def _windows_to_wsl_path(win_path: Path) -> Optional[str]:
    """Convert an absolute Windows drive path (E:\\foo\\bar) to WSL /mnt/e/foo/bar."""
    raw = str(win_path.resolve())
    m = re.match(r"^([A-Za-z]):\\(.*)$", raw)
    if not m:
        return None
    drive = m.group(1).lower()
    rest = m.group(2).replace("\\", "/")
    return f"/mnt/{drive}/{rest}"


def _extract_ssl_cert_details(port_el: ET.Element, port_id: int, raw_script_out: str) -> Dict[str, Any]:
    """Extract TLS subject, issuer, validity dates, and SANs from ssl-cert XML structure & text."""
    subject_str = ""
    issuer_str = ""
    not_before = ""
    not_after = ""
    sans: List[str] = []

    scr_el = next((s for s in port_el.findall("script") if s.attrib.get("id") == "ssl-cert"), None)
    if scr_el is not None:
        subj_tbl = next((t for t in scr_el.findall("table") if t.attrib.get("key") == "subject"), None)
        if subj_tbl is not None:
            parts = [f"{e.attrib.get('key')}={e.text}" for e in subj_tbl.findall("elem") if e.text]
            subject_str = ", ".join(parts)

        iss_tbl = next((t for t in scr_el.findall("table") if t.attrib.get("key") == "issuer"), None)
        if iss_tbl is not None:
            parts = [f"{e.attrib.get('key')}={e.text}" for e in iss_tbl.findall("elem") if e.text]
            issuer_str = ", ".join(parts)

        val_tbl = next((t for t in scr_el.findall("table") if t.attrib.get("key") == "validity"), None)
        if val_tbl is not None:
            for e in val_tbl.findall("elem"):
                if e.attrib.get("key") == "notBefore" and e.text:
                    not_before = e.text.strip()
                elif e.attrib.get("key") == "notAfter" and e.text:
                    not_after = e.text.strip()

        ext_tbl = next((t for t in scr_el.findall("table") if t.attrib.get("key") == "extensions"), None)
        if ext_tbl is not None:
            for ext_item in ext_tbl.findall("table"):
                name_el = next((e for e in ext_item.findall("elem") if e.attrib.get("key") == "name"), None)
                val_el = next((e for e in ext_item.findall("elem") if e.attrib.get("key") == "value"), None)
                if name_el is not None and name_el.text and "Subject Alternative Name" in name_el.text and val_el is not None and val_el.text:
                    for token in val_el.text.split(","):
                        cleaned_san = token.strip().replace("DNS:", "").strip()
                        if cleaned_san and cleaned_san not in sans:
                            sans.append(cleaned_san)

    # Fallback regex parsing on script output attribute
    if not subject_str:
        m = re.search(r"Subject:\s*([^\r\n]+)", raw_script_out, re.IGNORECASE)
        if m:
            subject_str = m.group(1).strip()
    if not issuer_str:
        m = re.search(r"Issuer:\s*([^\r\n]+)", raw_script_out, re.IGNORECASE)
        if m:
            issuer_str = m.group(1).strip()
    if not not_before:
        m = re.search(r"Not valid before:\s*([^\r\n]+)", raw_script_out, re.IGNORECASE)
        if m:
            not_before = m.group(1).strip()
    if not not_after:
        m = re.search(r"Not valid after:\s*([^\r\n]+)", raw_script_out, re.IGNORECASE)
        if m:
            not_after = m.group(1).strip()
    if not sans:
        m = re.search(r"Subject Alternative Name:\s*([^\r\n]+)", raw_script_out, re.IGNORECASE)
        if m:
            for token in m.group(1).split(","):
                cleaned_san = token.strip().replace("DNS:", "").strip()
                if cleaned_san and cleaned_san not in sans:
                    sans.append(cleaned_san)

    expired = False
    if not_after:
        date_part = not_after.split("T", 1)[0].split(" ", 1)[0]
        if re.match(r"^\d{4}-\d{2}-\d{2}$", date_part):
            try:
                exp_dt = datetime.strptime(date_part, "%Y-%m-%d").replace(tzinfo=timezone.utc)
                expired = exp_dt < datetime.now(timezone.utc)
            except ValueError:
                expired = False

    return {
        "port": port_id,
        "subject": subject_str,
        "issuer": issuer_str,
        "not_valid_before": not_before,
        "not_valid_after": not_after,
        "san": sans,
        "expired": expired,
        "raw": raw_script_out,
    }


def _extract_http_metadata(port_obs: NmapPortObservation) -> Optional[Dict[str, Any]]:
    """Extract structured HTTP/HTTPS metadata from service info, NSE scripts, and HTTP fingerprint-strings."""
    scripts = port_obs.scripts or {}
    fp_strings = scripts.get("fingerprint-strings", "")
    has_http_fp = "HTTP/1." in fp_strings or "HTTP/2" in fp_strings
    svc_lower = (port_obs.service or "").lower()
    is_web = (
        "http" in svc_lower
        or "ssl" in svc_lower
        or port_obs.port in LIKELY_WEB_PORTS
        or has_http_fp
        or any(k in scripts for k in ("http-title", "http-server-header", "http-security-headers"))
    )
    if not is_web or port_obs.state != "open":
        return None

    is_tls = "https" in svc_lower or "ssl" in svc_lower or port_obs.port in (443, 8443) or "ssl-cert" in scripts
    scheme = "https" if is_tls else "http"
    title = scripts.get("http-title", "").strip()
    if not title and has_http_fp:
        m_title = re.search(r"<title[^>]*>([^<]+)</title>", fp_strings, re.IGNORECASE)
        if m_title:
            title = m_title.group(1).strip()

    server_hdr = scripts.get("http-server-header", "").strip()
    if not server_hdr and has_http_fp:
        m_srv = re.search(r"Server:\s*([^\r\n]+)", fp_strings, re.IGNORECASE)
        if m_srv:
            server_hdr = m_srv.group(1).strip()
    if not server_hdr:
        server_hdr = f"{port_obs.product} {port_obs.version}".strip()

    sec_hdr_raw = scripts.get("http-security-headers", "").strip() or (fp_strings if has_http_fp else "")

    present_sec_headers: List[str] = []
    missing_sec_headers: List[str] = []
    if sec_hdr_raw:
        lower_hdr = sec_hdr_raw.lower()
        checks = [
            ("Strict-Transport-Security", ("strict_transport_security", "strict-transport-security"), is_tls),
            ("Content-Security-Policy", ("content_security_policy", "content-security-policy"), True),
            ("X-Frame-Options", ("x_frame_options", "x-frame-options", "frame-ancestors"), True),
            ("X-Content-Type-Options", ("x_content_type_options", "x-content-type-options"), True),
            ("Referrer-Policy", ("referrer_policy", "referrer-policy"), True),
        ]
        for canonical, needles, applicable in checks:
            if not applicable:
                continue
            if any(n in lower_hdr for n in needles):
                present_sec_headers.append(canonical)
            else:
                missing_sec_headers.append(canonical)

    return {
        "port": port_obs.port,
        "protocol": port_obs.protocol,
        "scheme": scheme,
        "available": True,
        "service": port_obs.service,
        "response_info": title or server_hdr or f"{scheme.upper()} listener open ({port_obs.reason})",
        "page_title": title or None,
        "server_header": server_hdr or None,
        "security_headers_present": present_sec_headers,
        "security_headers_missing": missing_sec_headers,
        "security_headers_raw": sec_hdr_raw or None,
        "scope_note": "Nmap NSE inspects root service response metadata; full website path discovery runs separately in Web Discovery.",
    }


def parse_nmap_xml(
    xml_text: str,
    fallback_target: str = "",
    scanner_position: str = "local_scanner_vantage",
) -> Dict[str, Any]:
    """
    Deterministically parse Nmap XML (-oX / -oA .xml) output into structured host,
    port, service, HTTP/TLS, OS, traceroute, and FirewallVisibilityReport objects.
    """
    cleaned = (xml_text or "").strip()
    if not cleaned:
        raise ValueError("Empty Nmap XML output.")

    # Guard against XML entity expansion (Billion Laughs / XXE) before slicing
    if "<!ENTITY" in cleaned.upper():
        raise ValueError("Refusing to parse XML containing <!ENTITY declarations.")

    start_idx = cleaned.find("<nmaprun")
    end_idx = cleaned.rfind("</nmaprun>")
    if start_idx != -1 and end_idx != -1:
        cleaned = cleaned[start_idx : end_idx + len("</nmaprun>")]

    root = ET.fromstring(cleaned)
    scanner_version = root.attrib.get("version", "")
    args_recorded = root.attrib.get("args", "")
    start_str = root.attrib.get("startstr", "")

    hosts_parsed: List[Dict[str, Any]] = []
    all_ports: List[NmapPortObservation] = []
    open_ports: List[NmapPortObservation] = []
    closed_ports: List[NmapPortObservation] = []
    filtered_ports: List[NmapPortObservation] = []
    open_filtered_ports: List[NmapPortObservation] = []
    unfiltered_ports: List[NmapPortObservation] = []
    extra_port_counts: Dict[str, int] = {}
    reasons_summary: Dict[str, int] = {}
    reachable_services: List[Dict[str, Any]] = []
    os_matches: List[Dict[str, Any]] = []
    os_families: List[Dict[str, Any]] = []
    http_metadata: List[Dict[str, Any]] = []
    tls_metadata: List[Dict[str, Any]] = []
    traceroute_hops: List[Dict[str, Any]] = []

    host_state = "down"
    host_reason = "no-response"
    resolved_addresses: List[str] = []
    hostnames: List[str] = []

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        cur_state = host_state
        cur_reason = host_reason
        if status_el is not None:
            cur_state = status_el.attrib.get("state", "unknown")
            cur_reason = status_el.attrib.get("reason", "")
            if cur_state == "up" or host_state != "up":
                host_state = cur_state
                host_reason = cur_reason

        addrs = []
        primary_host_ip = ""
        for addr_el in host_el.findall("address"):
            addr_val = addr_el.attrib.get("addr", "")
            addr_type = addr_el.attrib.get("addrtype", "ipv4")
            if addr_val and addr_type in ("ipv4", "ipv6"):
                addrs.append(addr_val)
                if not primary_host_ip:
                    primary_host_ip = addr_val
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
                det_method = svc_el.attrib.get("method", "table") if svc_el is not None else "table"
                conf_raw = svc_el.attrib.get("conf", "3") if svc_el is not None else "3"
                det_conf = int(conf_raw) if conf_raw.isdigit() else 3
                cpes = [cpe_el.text.strip() for cpe_el in (svc_el.findall("cpe") if svc_el is not None else []) if cpe_el.text]

                scripts_map: Dict[str, str] = {}
                for scr_el in port_el.findall("script"):
                    s_id = scr_el.attrib.get("id", "")
                    s_out = scr_el.attrib.get("output", "")
                    if s_id:
                        scripts_map[s_id] = s_out.strip()

                banner_str = (
                    scripts_map.get("banner")
                    or scripts_map.get("http-server-header")
                    or " ".join(part for part in (product, version, f"({extrainfo})" if extrainfo else "") if part).strip()
                )
                outdated_hint = _check_outdated_service_hint(product, version, svc_name)

                obs = NmapPortObservation(
                    port=port_id,
                    protocol=proto,
                    state=p_state,
                    target_ip=primary_host_ip,
                    reason=p_reason,
                    reason_ttl=p_ttl,
                    service=svc_name,
                    product=product,
                    version=version,
                    extrainfo=extrainfo,
                    banner=banner_str,
                    detection_method=det_method,
                    detection_confidence=det_conf,
                    potentially_outdated_note=outdated_hint,
                    cpe=cpes,
                    scripts=scripts_map,
                )
                all_ports.append(obs)

                if p_state == "open":
                    open_ports.append(obs)
                    reachable_services.append(
                        {
                            "port": port_id,
                            "protocol": proto,
                            "target_ip": primary_host_ip,
                            "service": svc_name or "unknown",
                            "product": product,
                            "version": version,
                            "banner": banner_str,
                            "detection_method": det_method,
                            "detection_confidence": det_conf,
                            "reason": p_reason,
                            "scripts": scripts_map,
                        }
                    )
                    http_entry = _extract_http_metadata(obs)
                    if http_entry:
                        http_entry["target_ip"] = primary_host_ip
                        http_metadata.append(http_entry)
                    if "ssl-cert" in scripts_map:
                        tls_entry = _extract_ssl_cert_details(port_el, port_id, scripts_map["ssl-cert"])
                        tls_entry["target_ip"] = primary_host_ip
                        tls_metadata.append(tls_entry)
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
                for osclass_el in osmatch_el.findall("osclass"):
                    fam = osclass_el.attrib.get("osfamily", "")
                    gen = osclass_el.attrib.get("osgen", "")
                    c_acc = osclass_el.attrib.get("accuracy", acc)
                    if fam:
                        os_families.append(
                            {
                                "os_family": fam,
                                "os_generation": gen,
                                "vendor": osclass_el.attrib.get("vendor", ""),
                                "accuracy": int(c_acc) if str(c_acc).isdigit() else 0,
                            }
                        )
            for osclass_el in os_el.findall("osclass"):
                fam = osclass_el.attrib.get("osfamily", "")
                gen = osclass_el.attrib.get("osgen", "")
                c_acc = osclass_el.attrib.get("accuracy", "0")
                if fam:
                    os_families.append(
                        {
                            "os_family": fam,
                            "os_generation": gen,
                            "vendor": osclass_el.attrib.get("vendor", ""),
                            "accuracy": int(c_acc) if str(c_acc).isdigit() else 0,
                        }
                    )

        trace_el = host_el.find("trace")
        if trace_el is not None:
            for hop_el in trace_el.findall("hop"):
                ttl_str = hop_el.attrib.get("ttl", "0")
                rtt_str = hop_el.attrib.get("rtt", "0")
                try:
                    rtt_val = float(rtt_str)
                except ValueError:
                    rtt_val = 0.0
                traceroute_hops.append(
                    {
                        "ttl": int(ttl_str) if ttl_str.isdigit() else 0,
                        "ipaddr": hop_el.attrib.get("ipaddr", ""),
                        "host": hop_el.attrib.get("host", ""),
                        "rtt_ms": rtt_val,
                    }
                )

        hosts_parsed.append(
            {
                "state": cur_state,
                "reason": cur_reason,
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

    total_ports_scanned = len(all_ports) + sum(extra_port_counts.values())

    fw_observations: List[str] = []
    total_filtered = len(filtered_ports) + int(extra_port_counts.get("filtered", 0))
    total_closed = len(closed_ports) + int(extra_port_counts.get("closed", 0))
    if total_filtered > 0:
        fw_observations.append(
            f"{total_filtered} port(s) returned no-response or ICMP prohibited, indicating active packet filtering between the scanner and target."
        )
    if open_ports:
        fw_observations.append(
            f"{len(open_ports)} TCP port(s) completed handshake from {scanner_position}: {', '.join(str(p.port) for p in open_ports[:15])}."
        )
    if total_closed > 0 and total_filtered == 0:
        fw_observations.append(
            f"{total_closed} port(s) responded with TCP RST/conn-refused, indicating packets reached the host stack without silent firewall drop."
        )

    firewall_report = FirewallVisibilityReport(
        scanner_network_position=scanner_position,
        host_state=host_state,
        host_reason=host_reason,
        total_ports_scanned=total_ports_scanned,
        open_ports=open_ports,
        closed_ports=closed_ports,
        filtered_ports=filtered_ports,
        open_filtered_ports=open_filtered_ports,
        unfiltered_ports=unfiltered_ports,
        extra_port_counts=extra_port_counts,
        reasons_summary=reasons_summary,
        reachable_services=reachable_services,
        firewall_observations=fw_observations,
    )

    top_os_match = os_matches[0] if os_matches else None
    top_os_family = os_families[0] if os_families else None
    os_detection_summary = {
        "performed": "-O" in args_recorded or " -A" in args_recorded,
        "os_family_guess": top_os_family["os_family"] if top_os_family else (top_os_match["name"].split()[0] if top_os_match else None),
        "os_name_guess": top_os_match["name"] if top_os_match else None,
        "confidence": top_os_match["accuracy"] if top_os_match else 0,
        "matches": os_matches[:5],
        "families": os_families[:5],
        "limitations": (
            "Remote TCP/IP stack OS fingerprinting requires raw-socket privileges plus at least one open and one closed TCP port, "
            "and may reflect middleboxes, load balancers, or reverse proxies rather than the origin OS."
        ),
    }

    discovery_method = "user-set (-Pn assumed host up)" if "-Pn" in args_recorded else "Nmap host discovery probe"

    return {
        "scanner": "nmap",
        "scanner_version": scanner_version,
        "recorded_args": args_recorded,
        "scan_timestamp": start_str or datetime.now(timezone.utc).isoformat(),
        "target": fallback_target or (hostnames[0] if hostnames else (resolved_addresses[0] if resolved_addresses else "")),
        "resolved_addresses": resolved_addresses,
        "hostnames": hostnames,
        "hosts": hosts_parsed,
        "host_discovery": {
            "target_hostname": fallback_target or (hostnames[0] if hostnames else ""),
            "target_ips": resolved_addresses,
            "reachable": host_state == "up",
            "host_state": host_state,
            "discovery_method": discovery_method,
            "response_reason": host_reason,
            "timestamp": start_str or datetime.now(timezone.utc).isoformat(),
        },
        "total_ports_scanned": total_ports_scanned,
        "ports": [p.model_dump() for p in all_ports],
        "os_matches": os_matches,
        "os_detection": os_detection_summary,
        "http_metadata": http_metadata,
        "tls_metadata": tls_metadata,
        "traceroute": traceroute_hops,
        "firewall_visibility": firewall_report.model_dump(),
        "elapsed_seconds": elapsed,
        "summary": summary_text,
    }


class NmapService(BaseToolAdapter):
    """Modular Nmap website & network reconnaissance and firewall visibility adapter."""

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

        profile = str(config.get("scan_profile", "standard")).lower()
        if profile not in APPROVED_SCAN_PROFILES:
            raise ToolInputValidationError(
                f"Unsupported Nmap scan_profile '{profile}'. Allowed profiles: {sorted(APPROVED_SCAN_PROFILES)}."
            )
        if profile == "advanced" and not (scope.authorize_advanced_scan or scope.enable_os_detection):
            raise ToolInputValidationError(
                "Nmap advanced profile (-A) requires explicit authorization ('authorize_advanced_scan' or 'enable_os_detection')."
            )

        ports = config.get("ports")
        if ports is not None and str(ports).strip():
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
        """Check if scanner runtime executes as UID 0 (required for -sS / -O / -sA)."""
        res, _ = await self.run_safe_command(["id", "-u"], use_wsl_runtime=use_wsl, timeout=5)
        stdout, _ = self.decode_result_streams(res)
        return res.status == "completed" and stdout.strip() == "0"

    async def resolve_and_validate_target_ips(
        self,
        target_host: str,
        scope: AssessmentTargetScope,
        pre_resolved_dns: Optional[Dict[str, Any]] = None,
        max_ips: int = 4,
    ) -> Dict[str, Any]:
        """
        Resolve target domain IPv4, IPv6, and CNAME chain before Nmap runs, and validate
        every resolved IP against cloud-metadata, private-IP, and optional CIDR scope rules.
        """
        # Direct IP literal check
        try:
            ip_obj = ipaddress.ip_address(target_host)
            ip_str = str(ip_obj)
            return {
                "hostname": target_host,
                "is_ip_literal": True,
                "ipv4_addresses": [ip_str] if ip_obj.version == 4 else [],
                "ipv6_addresses": [ip_str] if ip_obj.version == 6 else [],
                "cname_chain": [],
                "approved_scan_ips": [ip_str],
                "skipped_ips": [],
                "resolved": True,
                "errors": [],
            }
        except ValueError:
            pass

        ipv4_list: List[str] = []
        ipv6_list: List[str] = []
        cnames: List[str] = []
        errors: List[str] = []

        if pre_resolved_dns and isinstance(pre_resolved_dns, dict):
            ipv4_list = list(pre_resolved_dns.get("ipv4_addresses") or [])
            ipv6_list = list(pre_resolved_dns.get("ipv6_addresses") or [])
            cnames = list(pre_resolved_dns.get("cname_chain") or [])
            if pre_resolved_dns.get("resolution_error"):
                errors.append(str(pre_resolved_dns["resolution_error"]))

        # Supplement/resolve with dnspython + system resolver if pre_resolved_dns wasn't passed
        if not ipv4_list and not ipv6_list:
            if target_host in ("localhost", "localhost.localdomain"):
                ipv4_list = ["127.0.0.1"]
            else:
                def _sync_dns() -> Tuple[List[str], List[str], List[str], List[str]]:
                    v4: List[str] = []
                    v6: List[str] = []
                    cn: List[str] = []
                    errs: List[str] = []
                    resolver = dns.resolver.Resolver()
                    resolver.lifetime = 4.0
                    resolver.timeout = 2.0
                    try:
                        ans_cn = resolver.resolve(target_host, "CNAME")
                        for r in ans_cn:
                            t = str(r.target).rstrip(".")
                            if t and t not in cn:
                                cn.append(t)
                    except Exception:
                        pass
                    try:
                        ans_a = resolver.resolve(target_host, "A")
                        for r in ans_a:
                            ip_s = str(r.address)
                            if ip_s not in v4:
                                v4.append(ip_s)
                    except Exception as exc_a:
                        try:
                            infos = socket.getaddrinfo(target_host, None, socket.AF_INET)
                            for info in infos:
                                ip_s = info[4][0]
                                if ip_s not in v4:
                                    v4.append(ip_s)
                        except Exception:
                            errs.append(f"IPv4 resolution failed: {type(exc_a).__name__}")
                    try:
                        ans_aaaa = resolver.resolve(target_host, "AAAA")
                        for r in ans_aaaa:
                            ip_s = str(r.address)
                            if ip_s not in v6:
                                v6.append(ip_s)
                    except Exception:
                        pass
                    return v4, v6, cn, errs

                v4_res, v6_res, cn_res, err_res = await asyncio.to_thread(_sync_dns)
                ipv4_list.extend(x for x in v4_res if x not in ipv4_list)
                ipv6_list.extend(x for x in v6_res if x not in ipv6_list)
                cnames.extend(x for x in cn_res if x not in cnames)
                errors.extend(err_res)

        private_allowed = (
            scope.allow_private_scope
            or getattr(settings, "allow_private_targets", False)
            or getattr(settings, "lab_mode", False)
        )

        # Check if scope explicitly specifies IP/CIDR restrictions (when ALL scope entries are IPs/CIDRs)
        cidr_networks = []
        non_ip_scopes = []
        for s_pat in scope.authorized_scope:
            pat_clean = s_pat.strip()
            if not pat_clean:
                continue
            try:
                if "/" in pat_clean:
                    cidr_networks.append(ipaddress.ip_network(pat_clean, strict=False))
                else:
                    ip_single = ipaddress.ip_address(pat_clean)
                    cidr_networks.append(
                        ipaddress.ip_network(f"{ip_single}/{32 if ip_single.version == 4 else 128}", strict=False)
                    )
            except ValueError:
                non_ip_scopes.append(pat_clean)

        enforce_ip_cidrs = bool(cidr_networks) and not non_ip_scopes

        approved_ips: List[str] = []
        skipped_ips: List[Dict[str, str]] = []

        # Prefer IPv4 targets first for Nmap TCP scanning, then IPv6 if no IPv4 exists
        candidate_ips = ipv4_list if ipv4_list else ipv6_list
        for candidate in candidate_ips:
            if candidate in CLOUD_METADATA_HOSTS:
                skipped_ips.append({"ip": candidate, "reason": "Blocked cloud metadata address"})
                continue
            if is_private_or_loopback_host(candidate) and not private_allowed:
                skipped_ips.append(
                    {"ip": candidate, "reason": "Resolved to private/loopback IP without allow_private_scope"}
                )
                continue
            if enforce_ip_cidrs:
                ip_parsed = ipaddress.ip_address(candidate)
                if not any(ip_parsed in net for net in cidr_networks):
                    skipped_ips.append({"ip": candidate, "reason": "Outside authorised CIDR scope"})
                    continue
            if len(approved_ips) >= max_ips:
                skipped_ips.append({"ip": candidate, "reason": f"Capped at {max_ips} approved IPs for target"})
                continue
            approved_ips.append(candidate)

        if not approved_ips and not errors:
            if skipped_ips:
                errors.append(
                    f"All resolved IPs for '{target_host}' were blocked by scope/SSRF policy: {skipped_ips}"
                )
            else:
                errors.append(f"DNS resolution failed: '{target_host}' did not resolve to any IPv4 or IPv6 address.")

        return {
            "hostname": target_host,
            "is_ip_literal": False,
            "ipv4_addresses": ipv4_list,
            "ipv6_addresses": ipv6_list,
            "cname_chain": cnames,
            "approved_scan_ips": approved_ips,
            "skipped_ips": skipped_ips,
            "resolved": len(approved_ips) > 0,
            "errors": errors,
        }

    def build_nmap_argv(
        self,
        scan_targets: Sequence[str],
        scope: AssessmentTargetScope,
        config: Dict[str, Any],
        *,
        privileged: bool,
        oa_prefix: Optional[str] = None,
    ) -> Tuple[List[str], List[str], NmapScanProfile]:
        """
        Build safe Nmap CLI argument array supporting fast (-F), standard, full_tcp (-p-),
        ack_firewall, and advanced (-A) profiles, writing -oA artifacts (or -oX -).
        """
        binary = self._binary()
        notes: List[str] = []
        profile_raw = str(config.get("scan_profile", "standard")).lower()
        profile: NmapScanProfile = profile_raw if profile_raw in APPROVED_SCAN_PROFILES else "standard"  # type: ignore[assignment]
        timing = str(config.get("timing_template", "T3"))
        use_pn = bool(config.get("use_pn", True))
        service_detection = bool(config.get("service_detection", profile != "fast"))
        web_metadata = bool(config.get("collect_web_metadata", profile != "fast"))

        scan_flag = "-sS" if privileged else "-sT"
        if not privileged:
            notes.append("Unprivileged runtime detected: using TCP connect scan (-sT) instead of SYN scan (-sS).")

        argv: List[str] = [binary, scan_flag]

        if any(":" in t for t in scan_targets):
            argv.append("-6")

        if profile == "advanced":
            argv.append("-A")
            if not privileged:
                notes.append("Running -A without root privileges: version, scripts, and application checks remain active; raw OS fingerprinting is limited.")
        else:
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

        if use_pn:
            argv.append("-Pn")
        argv.extend(["-n", f"-{timing}", "--reason"])

        # Port selection by profile
        ports_spec = str(config.get("ports") or "").strip()
        if profile == "fast":
            argv.append("-F")
        elif profile == "full_tcp":
            argv.extend(["-p-", "--max-retries", "2"])
        elif ports_spec:
            argv.extend(["-p", ports_spec])
        else:
            top_ports = int(config.get("top_ports", 100))
            argv.extend(["--top-ports", str(top_ports)])

        if web_metadata and profile != "advanced":
            argv.extend(["--script", ",".join(APPROVED_WEB_SCRIPTS)])

        if oa_prefix:
            argv.extend(["-oA", oa_prefix])
        else:
            argv.extend(["-oX", "-"])

        argv.extend(["--", *scan_targets])
        return argv, notes, profile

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
                    f"From scanner vantage '{fw.get('scanner_network_position', 'local')}', Nmap scanned "
                    f"{parsed.get('total_ports_scanned', 0)} port(s) across {parsed.get('resolved_addresses', [target])} and observed "
                    f"{len(open_ports)} open, {total_filtered} filtered, {total_open_filtered} open|filtered, "
                    f"and {total_closed} closed port(s). {vantage_note}"
                ),
                category="Network & Firewall Visibility",
                severity="Informational",
                confidence="High",
                confidence_score=95,
                evidence={
                    "host_state": fw.get("host_state"),
                    "host_reason": fw.get("host_reason"),
                    "resolved_ips": parsed.get("resolved_addresses", []),
                    "total_ports_scanned": parsed.get("total_ports_scanned", 0),
                    "open_count": len(open_ports),
                    "filtered_count": total_filtered,
                    "closed_count": total_closed,
                    "open_filtered_count": total_open_filtered,
                    "reasons_summary": reasons_summary,
                    "ack_scan_performed": fw.get("ack_scan_performed", False),
                    "ack_unfiltered_ports": fw.get("ack_unfiltered_ports", []),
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

        seen_port_keys = set()
        for p in open_ports:
            port_num = int(p.get("port", 0))
            proto = p.get("protocol", "tcp")
            ip_tag = p.get("target_ip") or target
            dedup_key = f"{ip_tag}:{port_num}/{proto}"
            if dedup_key in seen_port_keys:
                continue
            seen_port_keys.add(dedup_key)

            svc = p.get("service") or "unknown"
            product = p.get("product") or ""
            version = p.get("version") or ""
            reason = p.get("reason") or "syn-ack"
            scripts: Dict[str, str] = p.get("scripts") or {}
            banner = " ".join(part for part in (svc, product, version) if part).strip()
            comp = f"{target} ({ip_tag}):{port_num}/{proto}" if ip_tag != target else f"{target}:{port_num}/{proto}"

            if port_num in SENSITIVE_EXPOSED_SERVICES:
                s_title, s_sev, s_cwe, s_rem = SENSITIVE_EXPOSED_SERVICES[port_num]
                findings.append(
                    AssessmentFinding(
                        finding_id=build_finding_id(assessment_id, "nmap", f"sensitive-port:{ip_tag}:{port_num}:{proto}"),
                        assessment_id=assessment_id,
                        target=target,
                        tool_name="nmap",
                        title=f"{s_title} ({port_num}/{proto})",
                        description=(
                            f"Port {port_num}/{proto} ({banner}) on {ip_tag} responded as OPEN (reason: {reason}) "
                            "from the scanner's network vantage point."
                        ),
                        category="Exposed Network Service",
                        severity=s_sev,
                        confidence="High",
                        confidence_score=92,
                        evidence={
                            "target_ip": ip_tag,
                            "port": port_num,
                            "protocol": proto,
                            "state": "open",
                            "reason": reason,
                            "service": svc,
                            "product": product,
                            "version": version,
                            "detection_method": p.get("detection_method"),
                            "detection_confidence": p.get("detection_confidence"),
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
                        finding_id=build_finding_id(assessment_id, "nmap", f"open-port:{ip_tag}:{port_num}:{proto}"),
                        assessment_id=assessment_id,
                        target=target,
                        tool_name="nmap",
                        title=f"Reachable Network Service on Port {port_num}/{proto} ({banner})",
                        description=(
                            f"TCP/IP service '{banner}' is open and reachable on {comp} "
                            f"(reason: {reason}, detection: {p.get('detection_method', 'table')}, conf: {p.get('detection_confidence', 3)}/10)."
                        ),
                        category="Service Enumeration",
                        severity="Informational",
                        confidence="High",
                        confidence_score=95,
                        evidence={
                            "target_ip": ip_tag,
                            "port": port_num,
                            "protocol": proto,
                            "reason": reason,
                            "service": svc,
                            "product": product,
                            "version": version,
                            "banner": p.get("banner"),
                            "detection_method": p.get("detection_method"),
                            "detection_confidence": p.get("detection_confidence"),
                            "scripts": scripts,
                        },
                        affected_component=comp,
                        cwe_cve_references=[],
                        owasp_mapping=None,
                        mitre_attack_mapping=mitre_disc,
                        reproduction_steps=[f"Run: nmap -sV -Pn -n -p {port_num} {ip_tag}"],
                        potential_impact="Informational asset inventory observation; verify service version is maintained.",
                        remediation="Ensure service is business-required, patched, and restricted to authorized clients.",
                        validation_status="Informational",
                    )
                )

            # Flag potentially outdated version banner strictly as 'Potential' without fabricating CVEs
            outdated_note = p.get("potentially_outdated_note")
            if outdated_note:
                findings.append(
                    AssessmentFinding(
                        finding_id=build_finding_id(assessment_id, "nmap", f"outdated-hint:{ip_tag}:{port_num}"),
                        assessment_id=assessment_id,
                        target=target,
                        tool_name="nmap",
                        title=f"Potentially Outdated Service Version Banner on Port {port_num}/{proto} ({product} {version})",
                        description=(
                            f"{outdated_note} Note: Version banners alone do not confirm vulnerability when OS vendors backport patches."
                        ),
                        category="Vulnerable and Outdated Components",
                        severity="Medium",
                        confidence="Medium",
                        confidence_score=65,
                        evidence={
                            "port": port_num,
                            "product": product,
                            "version": version,
                            "detection_confidence": p.get("detection_confidence"),
                            "verification_note": "No CVE auto-confirmed from banner string; verify package patch level.",
                        },
                        affected_component=comp,
                        cwe_cve_references=["CWE-1104"],
                        owasp_mapping="A06:2021 - Vulnerable and Outdated Components",
                        mitre_attack_mapping=mitre_disc,
                        reproduction_steps=[
                            f"Inspect banner via: nmap -sV -Pn -n -p {port_num} {ip_tag}",
                            "Check host package manager (dpkg/rpm) or vendor advisory patch level.",
                        ],
                        potential_impact="End-of-life or unpatched network daemons may expose known security weaknesses.",
                        remediation="Upgrade to a currently supported release or verify backported security patches.",
                        validation_status="Potential",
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
                            finding_id=build_finding_id(assessment_id, "nmap", f"http-sec-headers:{ip_tag}:{port_num}"),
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
                                f"Run: nmap -Pn -n -p {port_num} --script http-security-headers {ip_tag}"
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
                                    finding_id=build_finding_id(assessment_id, "nmap", f"expired-tls:{ip_tag}:{port_num}"),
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
                                    reproduction_steps=[f"Run: nmap -Pn -n -p {port_num} --script ssl-cert {ip_tag}"],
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

        # Step A: Resolve Domain -> Approved IPs & validate against scope before scanning
        resolution = await self.resolve_and_validate_target_ips(
            target_host=target_host,
            scope=scope,
            pre_resolved_dns=cfg.get("pre_resolved_dns"),
            max_ips=int(cfg.get("max_resolved_ips", 4)),
        )
        if not resolution["resolved"] or not resolution["approved_scan_ips"]:
            err_msg = (
                "; ".join(resolution["errors"])
                or f"Target '{target_host}' failed DNS resolution or scope IP validation; aborting Nmap scan."
            )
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
                structured_data={"hostname_ip_mapping": resolution},
                errors=[err_msg],
            )

        approved_ips: List[str] = resolution["approved_scan_ips"]
        _, use_wsl = self._resolve_execution_mode()
        scanner_pos = f"wsl:{self.runtime.distribution}" if use_wsl else "host"
        privileged = await self._has_raw_socket_privilege(use_wsl)

        # Prepare -oA evidence prefix when filesystem path is directly writable by Nmap
        ev_dir = self.get_evidence_dir(assessment_id)
        use_oa_files = bool(cfg.get("use_oa_files", True))
        oa_prefix_runtime: Optional[str] = None
        if use_oa_files:
            if use_wsl:
                oa_prefix_runtime = _windows_to_wsl_path(ev_dir / "nmap_scan")
            else:
                oa_prefix_runtime = str((ev_dir / "nmap_scan").resolve())

        argv, runtime_notes, profile = self.build_nmap_argv(
            approved_ips,
            scope,
            cfg,
            privileged=privileged,
            oa_prefix=oa_prefix_runtime,
        )

        timeout_sec = float(cfg.get("timeout_seconds") or self.default_timeout_seconds)
        commands_executed: List[List[str]] = []

        cmd_res, redacted_argv = await self.run_safe_command(
            argv,
            use_wsl_runtime=use_wsl,
            timeout=timeout_sec,
            cancel_event=cancel_event,
        )
        commands_executed.append(redacted_argv)
        stdout_text, stderr_text = self.decode_result_streams(cmd_res)

        evidence_files: List[str] = []
        errors: List[str] = []

        if cmd_res.status in ("cancelled", "timed_out"):
            if stdout_text:
                evidence_files.append(self.write_evidence_file(assessment_id, "nmap_partial.txt", stdout_text))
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
                commands_executed=commands_executed,
                evidence_files=evidence_files,
                errors=[cmd_res.error or f"Nmap {cmd_res.status}"],
            )

        # Retrieve XML from -oA file (`nmap_scan.xml`) or stdout (`-oX -`), falling back to `-oX -` if needed
        xml_file_path = ev_dir / "nmap_scan.xml"
        nmap_txt_path = ev_dir / "nmap_scan.nmap"
        gnmap_path = ev_dir / "nmap_scan.gnmap"
        xml_content = ""

        if xml_file_path.is_file():
            xml_content = xml_file_path.read_text(encoding="utf-8", errors="replace")
        elif "<nmaprun" in stdout_text:
            xml_content = stdout_text
        elif oa_prefix_runtime is not None:
            # Fallback to stdout XML (-oX -) if WSL mount wasn't accessible or mocked in tests
            argv_fb, _, _ = self.build_nmap_argv(
                approved_ips, scope, cfg, privileged=privileged, oa_prefix=None
            )
            cmd_res, red_fb = await self.run_safe_command(
                argv_fb, use_wsl_runtime=use_wsl, timeout=timeout_sec, cancel_event=cancel_event
            )
            commands_executed.append(red_fb)
            stdout_text, stderr_text = self.decode_result_streams(cmd_res)
            if "<nmaprun" in stdout_text:
                xml_content = stdout_text

        if "<nmaprun" not in xml_content:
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
                commands_executed=commands_executed,
                errors=errors,
            )

        # Ensure redacted XML and normal output are stored under evidence_files
        xml_rel = self.write_evidence_file(assessment_id, "nmap_scan.xml", xml_content)
        evidence_files.append(xml_rel)
        nmap_rel = ""
        gnmap_rel = ""
        if nmap_txt_path.is_file():
            nmap_rel = self.write_evidence_file(
                assessment_id, "nmap_scan.nmap", nmap_txt_path.read_text(encoding="utf-8", errors="replace")
            )
            evidence_files.append(nmap_rel)
        elif stdout_text and "<nmaprun" not in stdout_text:
            nmap_rel = self.write_evidence_file(assessment_id, "nmap_scan.nmap", stdout_text)
            evidence_files.append(nmap_rel)
        if gnmap_path.is_file():
            gnmap_rel = self.write_evidence_file(
                assessment_id, "nmap_scan.gnmap", gnmap_path.read_text(encoding="utf-8", errors="replace")
            )
            evidence_files.append(gnmap_rel)

        try:
            parsed = parse_nmap_xml(
                xml_content,
                fallback_target=target_host,
                scanner_position=scanner_pos,
            )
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
                commands_executed=commands_executed,
                evidence_files=evidence_files,
                errors=[f"Failed to parse Nmap XML output: {exc}"],
            )

        # Optional ACK firewall filtering scan (-sA) when ack_firewall profile or enable_ack_probe is chosen
        if (profile == "ack_firewall" or bool(cfg.get("enable_ack_probe"))) and not (
            cancel_event and cancel_event.is_set()
        ):
            if privileged:
                ack_ports = str(cfg.get("ports") or "80,443,22,8080")
                ack_argv = [self._binary(), "-sA", "-Pn", "-n", "-T3", "--reason", "-p", ack_ports, "-oX", "-", "--", approved_ips[0]]
                ack_res, red_ack = await self.run_safe_command(
                    ack_argv, use_wsl_runtime=use_wsl, timeout=min(60.0, timeout_sec), cancel_event=cancel_event
                )
                commands_executed.append(red_ack)
                ack_out, _ = self.decode_result_streams(ack_res)
                if "<nmaprun" in ack_out:
                    try:
                        ack_parsed = parse_nmap_xml(ack_out, fallback_target=target_host, scanner_position=scanner_pos)
                        ack_fw = ack_parsed.get("firewall_visibility", {})
                        ack_unfilt = [int(p["port"]) for p in ack_fw.get("unfiltered_ports", [])]
                        ack_filt = [int(p["port"]) for p in ack_fw.get("filtered_ports", [])]
                        parsed["firewall_visibility"]["ack_scan_performed"] = True
                        parsed["firewall_visibility"]["ack_unfiltered_ports"] = ack_unfilt
                        parsed["firewall_visibility"]["ack_filtered_ports"] = ack_filt
                        parsed["firewall_visibility"]["firewall_observations"].append(
                            f"ACK rule probe (-sA): {len(ack_unfilt)} port(s) unfiltered (RST received) and "
                            f"{len(ack_filt)} port(s) filtered. Reminder: ACK 'unfiltered' does NOT mean a port is open."
                        )
                    except Exception:
                        pass
            else:
                runtime_notes.append(
                    "Optional TCP ACK scan (-sA) requires raw-socket root privileges; firewall assessment derived from primary TCP probe responses."
                )

        finished_iso = self.utc_now_iso()
        duration_sec = round(time.perf_counter() - t0, 3)

        # Populate Common Nmap Result Structure (Section 6) alongside existing keys
        common_result = CommonNmapResult(
            assessment_id=assessment_id,
            target_hostname=target_host,
            target_ip=approved_ips[0] if approved_ips else "",
            target_ips=approved_ips,
            hostname_ip_mapping=resolution,
            scan_profile=profile,
            scan_arguments=commands_executed[0] if commands_executed else [],
            tool_version=avail.version or parsed.get("scanner_version"),
            scan_start_time=started_iso,
            scan_finish_time=finished_iso,
            scan_duration=duration_sec,
            host_status=parsed.get("host_discovery", {}),
            total_ports_scanned=int(parsed.get("total_ports_scanned", 0)),
            ports=[NmapPortObservation(**p) for p in parsed.get("ports", [])],
            os_detection=parsed.get("os_detection", {}),
            http_metadata=parsed.get("http_metadata", []),
            tls_metadata=parsed.get("tls_metadata", []),
            firewall_visibility=FirewallVisibilityReport(**parsed["firewall_visibility"]),
            traceroute=parsed.get("traceroute", []),
            raw_xml_location=xml_rel,
            raw_nmap_location=nmap_rel,
            raw_gnmap_location=gnmap_rel,
            execution_status="completed" if not errors else "partial",
            errors=errors,
        )

        parsed["runtime_notes"] = runtime_notes
        parsed["hostname_ip_mapping"] = resolution
        parsed["scan_profile"] = profile
        parsed["common_result"] = common_result.model_dump()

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
            finished_at=finished_iso,
            duration_seconds=duration_sec,
            progress=100,
            commands_executed=commands_executed,
            findings=findings,
            severity_distribution=compute_severity_distribution(findings),
            structured_data=parsed,
            evidence_files=evidence_files,
            errors=errors,
        )


nmap_service = NmapService()
