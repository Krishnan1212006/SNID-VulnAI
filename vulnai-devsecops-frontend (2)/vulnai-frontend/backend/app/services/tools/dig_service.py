"""
dig DNS Intelligence & DNSSEC Collection Adapter (dig_service).

Collects and parses complete website DNS intelligence:
- Standard records: A, AAAA, CNAME, MX (with priority), NS, TXT, SOA (serial & timing), CAA (flags/tag/value), DNSKEY
- DNSSEC validation queries: dig +dnssec TARGET A and dig TARGET DS
- Delegation trace: dig +trace TARGET
- Email authentication lookups:
  - DMARC: dig _dmarc.TARGET TXT
  - DKIM: dig <selector>._domainkey.TARGET TXT ONLY when explicit/discovered selectors are supplied
- Zone transfer check (AXFR): ONLY when explicitly authorised (scope.authorize_zone_transfer=True)

Stores the Common dig Result Structure (assessment_id, target_domain, dns_query_type,
dns_answer, ttl, nameserver, dnssec_status, query_timestamp, raw_response, execution_status, errors)
plus structured hostname-to-IP resolution summary for downstream Nmap verification.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import shutil
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from app.core.config import settings
from app.schemas.assessment import (
    AssessmentFinding,
    AssessmentTargetScope,
    DnsQueryObservation,
    ToolAvailabilityStatus,
    ToolExecutionResult,
)
from app.services.mitre_attack import map_finding_to_mitre
from app.services.redaction import redact_text
from app.services.tools.base import (
    BaseToolAdapter,
    ToolInputValidationError,
    build_finding_id,
    compute_severity_distribution,
)

STANDARD_RECORD_TYPES: Tuple[str, ...] = (
    "A",
    "AAAA",
    "CNAME",
    "MX",
    "NS",
    "TXT",
    "SOA",
    "CAA",
    "DNSKEY",
)
EXTENDED_RECORD_TYPES: Tuple[str, ...] = (*STANDARD_RECORD_TYPES, "DS")

_DIG_VERSION_RE = re.compile(r"DiG\s+([0-9][0-9A-Za-z._-]*)", re.IGNORECASE)
_HEADER_STATUS_RE = re.compile(r"opcode:\s*[A-Z]+,\s*status:\s*([A-Z0-9_]+)", re.IGNORECASE)
_FLAGS_RE = re.compile(r";;\s*flags:\s*([^;]+);", re.IGNORECASE)
_EDNS_FLAGS_RE = re.compile(r"EDNS:\s*version:\s*\d+,\s*flags:\s*([^;]+);", re.IGNORECASE)
_SERVER_RE = re.compile(r";;\s*SERVER:\s*([^\s#(]+)", re.IGNORECASE)
_TRACE_HOP_RE = re.compile(
    r";;\s*Received\s+\d+\s+bytes\s+from\s+([^\s#]+)#\d+\(([^)]+)\)\s+in\s+([0-9.]+)\s*ms",
    re.IGNORECASE,
)
_RR_LINE_RE = re.compile(r"^(\S+)\s+(\d+)\s+(?:IN|CH|HS)\s+([A-Z0-9]+)\s+(.+)$")
_SELECTOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")


def _parse_mx_value(val: str) -> Optional[Dict[str, Any]]:
    parts = val.strip().split(None, 1)
    if len(parts) == 2 and parts[0].isdigit():
        return {"priority": int(parts[0]), "exchange": parts[1].strip()}
    return None


def _parse_soa_value(val: str) -> Optional[Dict[str, Any]]:
    # Format: mname rname serial refresh retry expire minimum
    cleaned = val.replace("(", " ").replace(")", " ")
    parts = cleaned.split()
    if len(parts) >= 7:
        try:
            return {
                "mname": parts[0],
                "rname": parts[1],
                "serial": int(parts[2]),
                "refresh": int(parts[3]),
                "retry": int(parts[4]),
                "expire": int(parts[5]),
                "minimum_ttl": int(parts[6]),
            }
        except ValueError:
            return {"mname": parts[0], "rname": parts[1], "raw": val}
    return None


def _parse_caa_value(val: str) -> Optional[Dict[str, Any]]:
    # Format: 0 issue "letsencrypt.org"
    parts = val.strip().split(None, 2)
    if len(parts) == 3 and parts[0].isdigit():
        return {
            "flags": int(parts[0]),
            "tag": parts[1].strip().lower(),
            "value": parts[2].strip().strip('"'),
        }
    return None


def parse_dig_output(raw_output: str, query_name: str, query_type: str) -> Dict[str, Any]:
    """
    Deterministically parse full BIND `dig` output into structured fields:
    dns_response (RCODE), flags, nameserver, answer records, MX priority, SOA timing,
    CAA tags, TTL, and DNSSEC metadata.
    """
    text = (raw_output or "").strip()
    if not text:
        return {
            "dns_response": "NO_OUTPUT",
            "flags": [],
            "nameserver": None,
            "ttl": None,
            "record_values": [],
            "records_detailed": [],
            "mx_records": [],
            "soa_record": None,
            "caa_records": [],
            "cname_targets": [],
            "dnssec_status": "unsigned",
            "dnssec_info": {"ad_flag": False, "do_flag": False, "rrsig_present": False, "rrsig_records": []},
            "query_status": "error",
        }

    status_match = _HEADER_STATUS_RE.search(text)
    rcode = status_match.group(1).upper() if status_match else "UNKNOWN"

    flags: List[str] = []
    flags_match = _FLAGS_RE.search(text)
    if flags_match:
        flags = [f.strip().lower() for f in flags_match.group(1).split() if f.strip()]

    edns_flags: List[str] = []
    edns_match = _EDNS_FLAGS_RE.search(text)
    if edns_match:
        edns_flags = [f.strip().lower() for f in edns_match.group(1).split() if f.strip()]

    server_match = _SERVER_RE.search(text)
    nameserver = server_match.group(1).strip() if server_match else None

    in_answer = False
    records_detailed: List[Dict[str, Any]] = []
    record_values: List[str] = []
    rrsig_records: List[str] = []
    mx_records: List[Dict[str, Any]] = []
    soa_record: Optional[Dict[str, Any]] = None
    caa_records: List[Dict[str, Any]] = []
    cname_targets: List[str] = []
    first_ttl: Optional[int] = None

    qtype_upper = query_type.upper()
    is_axfr = qtype_upper == "AXFR"
    axfr_failed = "transfer failed" in text.lower() or "communications error" in text.lower()

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            if in_answer:
                in_answer = False
            continue

        if line.upper().startswith(";; ANSWER SECTION:"):
            in_answer = True
            continue
        if line.startswith(";;"):
            if in_answer:
                in_answer = False
            continue
        if line.startswith(";"):
            continue

        if in_answer or (is_axfr and not axfr_failed):
            m = _RR_LINE_RE.match(line)
            if not m:
                continue
            r_name, r_ttl_str, r_type, r_val = m.group(1), m.group(2), m.group(3).upper(), m.group(4).strip()
            r_ttl = int(r_ttl_str)
            if first_ttl is None:
                first_ttl = r_ttl

            rec_entry: Dict[str, Any] = {
                "name": r_name,
                "ttl": r_ttl,
                "type": r_type,
                "value": r_val,
            }

            if r_type == "MX":
                mx_parsed = _parse_mx_value(r_val)
                if mx_parsed:
                    rec_entry["priority"] = mx_parsed["priority"]
                    rec_entry["exchange"] = mx_parsed["exchange"]
                    mx_records.append(mx_parsed)
            elif r_type == "SOA":
                soa_parsed = _parse_soa_value(r_val)
                if soa_parsed:
                    soa_record = soa_parsed
                    rec_entry["soa"] = soa_parsed
            elif r_type == "CAA":
                caa_parsed = _parse_caa_value(r_val)
                if caa_parsed:
                    caa_records.append(caa_parsed)
                    rec_entry["caa"] = caa_parsed
            elif r_type == "CNAME":
                cname_targets.append(r_val.rstrip("."))

            records_detailed.append(rec_entry)

            if r_type == "RRSIG":
                rrsig_records.append(r_val)
            else:
                record_values.append(r_val if r_type == qtype_upper or is_axfr else f"{r_type} {r_val}")

    mx_records.sort(key=lambda item: item.get("priority", 0))

    if is_axfr and axfr_failed:
        rcode = "TRANSFER_FAILED"
        query_status = "empty"
    elif rcode == "NXDOMAIN":
        query_status = "nxdomain"
    elif rcode in ("SERVFAIL", "REFUSED", "FORMERR", "UNKNOWN"):
        query_status = "error" if not record_values else "completed"
    elif not record_values and not rrsig_records:
        query_status = "empty"
    else:
        query_status = "completed"

    ad_flag = "ad" in flags
    rrsig_present = len(rrsig_records) > 0
    if ad_flag and rrsig_present:
        dnssec_status = "signed_validated"
    elif rrsig_present or (qtype_upper in ("DNSKEY", "DS") and len(record_values) > 0):
        dnssec_status = "signed_rrsig_present"
    else:
        dnssec_status = "unsigned"

    dnssec_info = {
        "ad_flag": ad_flag,
        "do_flag": "do" in edns_flags,
        "rrsig_present": rrsig_present,
        "rrsig_count": len(rrsig_records),
        "rrsig_records": rrsig_records[:10],
        "status": dnssec_status,
    }

    return {
        "dns_response": rcode,
        "flags": flags,
        "nameserver": nameserver,
        "ttl": first_ttl,
        "record_values": record_values,
        "records_detailed": records_detailed,
        "mx_records": mx_records,
        "soa_record": soa_record,
        "caa_records": caa_records,
        "cname_targets": cname_targets,
        "dnssec_status": dnssec_status,
        "dnssec_info": dnssec_info,
        "query_status": query_status,
    }


def parse_dig_trace_output(raw_output: str, query_name: str) -> Dict[str, Any]:
    """Parse `dig +trace TARGET` delegation path hops without failing on partial hops."""
    text = (raw_output or "").strip()
    if not text:
        return {
            "dns_response": "NO_OUTPUT",
            "hops": [],
            "record_values": [],
            "nameserver": None,
            "dnssec_status": "unsigned",
            "dnssec_info": {"ds_present": False, "rrsig_present": False},
            "query_status": "error",
        }

    hops: List[Dict[str, Any]] = []
    record_values: List[str] = []
    ds_present = False
    rrsig_present = False
    last_server: Optional[str] = None
    current_records: List[str] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        hop_m = _TRACE_HOP_RE.search(line)
        if hop_m:
            srv_ip, srv_name, ms = hop_m.group(1), hop_m.group(2), hop_m.group(3)
            last_server = srv_name or srv_ip
            hops.append(
                {
                    "server_ip": srv_ip,
                    "server_name": srv_name,
                    "latency_ms": float(ms),
                    "records": list(current_records),
                }
            )
            current_records = []
            continue

        if line.startswith(";"):
            continue
        rr_m = _RR_LINE_RE.match(line)
        if rr_m:
            r_name, _, r_type, r_val = rr_m.group(1), rr_m.group(2), rr_m.group(3).upper(), rr_m.group(4).strip()
            if r_type == "DS":
                ds_present = True
            elif r_type == "RRSIG":
                rrsig_present = True
            entry = f"{r_name} {r_type} {r_val}"
            current_records.append(entry)
            if r_type in ("NS", "A", "AAAA", "CNAME", "DS"):
                record_values.append(entry)

    status = "completed" if (hops or record_values) else "empty"
    dnssec_status = "signed_rrsig_present" if (ds_present or rrsig_present) else "unsigned"
    return {
        "dns_response": "TRACE_OK" if status == "completed" else "TRACE_INCOMPLETE",
        "hops": hops,
        "record_values": record_values[:30],
        "nameserver": last_server,
        "dnssec_status": dnssec_status,
        "dnssec_info": {"ds_present": ds_present, "rrsig_present": rrsig_present, "hop_count": len(hops)},
        "query_status": status,
    }


def _extract_ip_literals(values: Sequence[str], family: int) -> List[str]:
    extracted: List[str] = []
    for raw in values:
        token = str(raw).strip().split()[-1] if raw else ""
        try:
            ip_obj = ipaddress.ip_address(token)
            if (family == 4 and ip_obj.version == 4) or (family == 6 and ip_obj.version == 6):
                ip_str = str(ip_obj)
                if ip_str not in extracted:
                    extracted.append(ip_str)
        except ValueError:
            continue
    return extracted


class DigService(BaseToolAdapter):
    """Modular dig DNS intelligence, DMARC/DKIM, and DNSSEC collection adapter."""

    tool_name = "dig"
    supported_target_types = ("domain", "web_application", "network_host")
    default_timeout_seconds = settings.scanner_timeout_dig

    def _binary(self) -> str:
        return settings.scanner_path_dig or "dig"

    def _resolve_execution_mode(self) -> Tuple[str, bool]:
        binary = self._binary()
        if not self.runtime.uses_wsl and shutil.which(binary):
            return binary, False
        if shutil.which(binary) and not settings.scanner_path_dig:
            return binary, False
        return binary, self.runtime.uses_wsl

    def validate_tool_config(
        self,
        normalized_host: str,
        scope: AssessmentTargetScope,
        config: Dict[str, Any],
    ) -> None:
        super().validate_tool_config(normalized_host, scope, config)
        req_types = config.get("record_types")
        if req_types is not None:
            allowed = set(EXTENDED_RECORD_TYPES)
            for rt in req_types:
                if str(rt).upper() not in allowed:
                    raise ToolInputValidationError(
                        f"Unsupported DNS record type '{rt}'. Supported: {list(EXTENDED_RECORD_TYPES)}"
                    )
        resolver = config.get("nameserver")
        if resolver is not None:
            res_str = str(resolver).strip()
            try:
                ipaddress.ip_address(res_str)
            except ValueError as exc:
                raise ToolInputValidationError("Custom nameserver must be a valid IPv4 or IPv6 literal.") from exc

        dkim_selectors = config.get("dkim_selectors")
        if dkim_selectors is not None:
            if not isinstance(dkim_selectors, list):
                raise ToolInputValidationError("dkim_selectors must be a list of selector names.")
            for sel in dkim_selectors[:10]:
                s_clean = str(sel).strip()
                if s_clean and not _SELECTOR_RE.match(s_clean):
                    raise ToolInputValidationError(f"Invalid DKIM selector '{s_clean}'.")

    async def check_availability(self) -> ToolAvailabilityStatus:
        binary, use_wsl = self._resolve_execution_mode()
        res, _ = await self.run_safe_command([binary, "-v"], use_wsl_runtime=use_wsl, timeout=10)
        stdout, stderr = self.decode_result_streams(res)
        combined = f"{stdout}\n{stderr}".strip()
        match = _DIG_VERSION_RE.search(combined)
        available = match is not None
        return ToolAvailabilityStatus(
            tool_name="dig",
            available=available,
            version=match.group(1) if match else None,
            runtime=f"wsl:{self.runtime.distribution}" if use_wsl else "host",
            binary_or_module=binary,
            install_command="sudo apt update && sudo apt install -y dnsutils",
            status_message="dig ready" if available else (res.error or stderr or "dig binary not available"),
        )

    @staticmethod
    def _is_ip_literal(target_host: str) -> bool:
        try:
            ipaddress.ip_address(target_host)
            return True
        except ValueError:
            return False

    def _build_observation(
        self,
        *,
        assessment_id: str,
        target_domain: str,
        query_type: str,
        query_name: str,
        parsed: Dict[str, Any],
        raw_text: str,
        duration_ms: float,
        timed_out: bool = False,
        error_msg: Optional[str] = None,
    ) -> DnsQueryObservation:
        q_status = "timed_out" if timed_out else parsed["query_status"]
        err_list = [error_msg] if error_msg else []
        return DnsQueryObservation(
            assessment_id=assessment_id,
            target_domain=target_domain,
            query_type=query_type,
            dns_query_type=query_type,
            query_name=query_name,
            dns_response="TIMEOUT" if timed_out else parsed["dns_response"],
            record_values=parsed.get("record_values", []),
            dns_answer=parsed.get("record_values", []),
            records_detailed=parsed.get("records_detailed", []),
            mx_records=parsed.get("mx_records", []),
            soa_record=parsed.get("soa_record"),
            caa_records=parsed.get("caa_records", []),
            ttl=parsed.get("ttl"),
            nameserver=parsed.get("nameserver"),
            dnssec_status=parsed.get("dnssec_status", "unsigned"),
            dnssec_info=parsed.get("dnssec_info", {}),
            query_status=q_status,
            execution_status=q_status,
            raw_response=redact_text(raw_text)[:12000],
            duration_ms=duration_ms,
            error=error_msg,
            errors=err_list,
        )

    def _normalize_findings(
        self,
        assessment_id: str,
        target: str,
        observations: List[DnsQueryObservation],
        is_ip: bool,
    ) -> List[AssessmentFinding]:
        findings: List[AssessmentFinding] = []
        by_type: Dict[str, DnsQueryObservation] = {obs.query_type: obs for obs in observations}

        populated = {
            obs.query_type: obs.record_values
            for obs in observations
            if obs.record_values and obs.query_status == "completed"
        }
        mitre_dns = map_finding_to_mitre({"title": "DNS Reconnaissance", "category": "Reconnaissance", "tool": "dig"})

        findings.append(
            AssessmentFinding(
                finding_id=build_finding_id(assessment_id, "dig", f"dns-inventory:{target}"),
                assessment_id=assessment_id,
                target=target,
                tool_name="dig",
                title=f"DNS Intelligence Summary for {target} ({len(populated)} record categories populated)",
                description=(
                    f"Collected {len(observations)} DNS intelligence queries via dig across standard record types, "
                    "DMARC/DKIM, DNSSEC validation, and delegation metadata."
                ),
                category="DNS Intelligence",
                severity="Informational",
                confidence="High",
                confidence_score=95,
                evidence={
                    "populated_record_types": list(populated.keys()),
                    "a_records": by_type.get("A").record_values if "A" in by_type else [],
                    "aaaa_records": by_type.get("AAAA").record_values if "AAAA" in by_type else [],
                    "cname_records": by_type.get("CNAME").record_values if "CNAME" in by_type else [],
                    "ns_records": by_type.get("NS").record_values if "NS" in by_type else [],
                    "mx_records": by_type.get("MX").mx_records if "MX" in by_type else [],
                    "soa_record": by_type.get("SOA").soa_record if "SOA" in by_type else None,
                    "caa_records": by_type.get("CAA").caa_records if "CAA" in by_type else [],
                },
                affected_component=target,
                cwe_cve_references=[],
                owasp_mapping=None,
                mitre_attack_mapping=mitre_dns,
                reproduction_steps=[f"Run: dig {target} A AAAA CNAME MX NS TXT SOA CAA DNSKEY"],
                potential_impact="Public DNS records reveal hosting infrastructure, mail routing, and verification tokens.",
                remediation="Audit public TXT and subdomain records periodically to remove stale third-party verifications or dangling CNAMEs.",
                validation_status="Informational",
            )
        )

        if is_ip or target in ("localhost", "localhost.localdomain"):
            return findings

        a_obs = by_type.get("A")
        soa_obs = by_type.get("SOA")
        if a_obs and a_obs.query_status == "nxdomain" and (not soa_obs or soa_obs.query_status == "nxdomain"):
            return findings

        # 1. Missing CAA record check
        caa_obs = by_type.get("CAA")
        if caa_obs and caa_obs.query_status == "empty" and caa_obs.dns_response == "NOERROR":
            findings.append(
                AssessmentFinding(
                    finding_id=build_finding_id(assessment_id, "dig", f"missing-caa:{target}"),
                    assessment_id=assessment_id,
                    target=target,
                    tool_name="dig",
                    title=f"No DNS CAA Record Published for {target}",
                    description=(
                        f"dig query 'dig {target} CAA' returned NOERROR with 0 CAA records. "
                        "Any public Certificate Authority can issue TLS certificates for this domain if domain control were compromised."
                    ),
                    category="DNS & PKI Hardening",
                    severity="Low",
                    confidence="High",
                    confidence_score=88,
                    evidence={"query": f"dig {target} CAA", "rcode": caa_obs.dns_response, "records": []},
                    affected_component=f"DNS:{target} (CAA)",
                    cwe_cve_references=[],
                    owasp_mapping="A05:2021 - Security Misconfiguration",
                    mitre_attack_mapping=mitre_dns,
                    reproduction_steps=[f"Execute: dig {target} CAA and verify empty ANSWER SECTION."],
                    potential_impact="Lack of CAA policy permits unauthorized CAs to issue certificates upon validation weaknesses.",
                    remediation="Publish DNS CAA records restricting issuance (issue / issuewild) exclusively to approved Certificate Authorities.",
                    validation_status="Confirmed",
                )
            )

        # 2. Mail anti-spoofing SPF & DMARC checks when MX records exist
        mx_obs = by_type.get("MX")
        txt_obs = by_type.get("TXT")
        dmarc_obs = by_type.get("DMARC")
        if mx_obs and mx_obs.record_values:
            if txt_obs and txt_obs.dns_response == "NOERROR":
                has_spf = any("v=spf1" in val.lower() for val in txt_obs.record_values)
                if not has_spf:
                    findings.append(
                        AssessmentFinding(
                            finding_id=build_finding_id(assessment_id, "dig", f"missing-spf:{target}"),
                            assessment_id=assessment_id,
                            target=target,
                            tool_name="dig",
                            title=f"Mail-Enabled Domain Missing SPF TXT Policy ({target})",
                            description=(
                                f"Domain {target} publishes MX records ({len(mx_obs.record_values)} mail exchangers) "
                                "but no 'v=spf1' TXT record was observed."
                            ),
                            category="Email & DNS Security",
                            severity="Low",
                            confidence="High",
                            confidence_score=86,
                            evidence={"mx_records": mx_obs.record_values, "txt_records": txt_obs.record_values},
                            affected_component=f"DNS:{target} (TXT/SPF)",
                            cwe_cve_references=["CWE-290"],
                            owasp_mapping="A05:2021 - Security Misconfiguration",
                            mitre_attack_mapping=mitre_dns,
                            reproduction_steps=[f"Run: dig {target} MX", f"Run: dig {target} TXT"],
                            potential_impact="Increases susceptibility of the domain to sender address spoofing and phishing abuse.",
                            remediation="Publish a restrictive SPF TXT record (e.g. 'v=spf1 ... -all') alongside DKIM and DMARC policies.",
                            validation_status="Potential",
                        )
                    )

            if dmarc_obs and dmarc_obs.query_status in ("empty", "nxdomain"):
                findings.append(
                    AssessmentFinding(
                        finding_id=build_finding_id(assessment_id, "dig", f"missing-dmarc:{target}"),
                        assessment_id=assessment_id,
                        target=target,
                        tool_name="dig",
                        title=f"No DMARC Policy Published at _dmarc.{target}",
                        description=(
                            f"Mail-enabled domain {target} has no 'v=DMARC1' TXT record at _dmarc.{target} "
                            f"(dig status: {dmarc_obs.dns_response})."
                        ),
                        category="Email & DNS Security",
                        severity="Low",
                        confidence="High",
                        confidence_score=87,
                        evidence={"query": f"dig _dmarc.{target} TXT", "rcode": dmarc_obs.dns_response},
                        affected_component=f"DNS:_dmarc.{target} (TXT)",
                        cwe_cve_references=["CWE-290"],
                        owasp_mapping="A05:2021 - Security Misconfiguration",
                        mitre_attack_mapping=mitre_dns,
                        reproduction_steps=[f"Run: dig _dmarc.{target} TXT"],
                        potential_impact="Receivers lack domain-level enforcement guidance (quarantine/reject) for unauthenticated mail.",
                        remediation=f"Publish a DMARC record at _dmarc.{target} (e.g. 'v=DMARC1; p=quarantine; rua=mailto:...').",
                        validation_status="Confirmed",
                    )
                )

        # 3. DNSSEC posture check
        dnssec_obs = by_type.get("A+DNSSEC")
        dnskey_obs = by_type.get("DNSKEY")
        if dnssec_obs and dnssec_obs.dns_response == "NOERROR":
            signed = bool(dnssec_obs.dnssec_info.get("rrsig_present")) or bool(
                dnskey_obs and dnskey_obs.record_values
            )
            if not signed:
                findings.append(
                    AssessmentFinding(
                        finding_id=build_finding_id(assessment_id, "dig", f"unsigned-dnssec:{target}"),
                        assessment_id=assessment_id,
                        target=target,
                        tool_name="dig",
                        title=f"DNSSEC Signatures Not Observed on {target}",
                        description=(
                            f"Query 'dig +dnssec {target} A' and 'dig {target} DNSKEY' returned unsigned responses "
                            "(no RRSIG or DNSKEY records)."
                        ),
                        category="DNS Integrity (DNSSEC)",
                        severity="Informational",
                        confidence="High",
                        confidence_score=85,
                        evidence={
                            "dnssec_info": dnssec_obs.dnssec_info,
                            "dnskey_count": len(dnskey_obs.record_values) if dnskey_obs else 0,
                        },
                        affected_component=f"DNS:{target} (DNSSEC)",
                        cwe_cve_references=["CWE-345"],
                        owasp_mapping="A08:2021 - Software and Data Integrity Failures",
                        mitre_attack_mapping=mitre_dns,
                        reproduction_steps=[f"Run: dig +dnssec {target} A", f"Run: dig {target} DNSKEY"],
                        potential_impact="Recursive resolvers cannot cryptographically verify DNS answer authenticity.",
                        remediation="Consider enabling DNSSEC zone signing and publishing DS records at the domain registrar where operationally supported.",
                        validation_status="Informational",
                    )
                )

        # 4. Authorized AXFR zone transfer result (only present when authorize_zone_transfer=True)
        for obs in observations:
            if obs.query_type.startswith("AXFR") and obs.query_status == "completed" and len(obs.record_values) > 0:
                findings.append(
                    AssessmentFinding(
                        finding_id=build_finding_id(assessment_id, "dig", f"axfr-exposed:{obs.query_type}:{target}"),
                        assessment_id=assessment_id,
                        target=target,
                        tool_name="dig",
                        title=f"Unrestricted DNS Zone Transfer (AXFR) Permitted ({obs.nameserver or obs.query_type})",
                        description=(
                            f"Authorized AXFR check against {obs.nameserver or target} returned "
                            f"{len(obs.record_values)} full zone records."
                        ),
                        category="DNS Misconfiguration",
                        severity="High",
                        confidence="High",
                        confidence_score=96,
                        evidence={
                            "query_type": obs.query_type,
                            "nameserver": obs.nameserver,
                            "records_transferred_count": len(obs.record_values),
                            "sample_records": obs.record_values[:10],
                        },
                        affected_component=f"DNS:{target} ({obs.nameserver or 'AXFR'})",
                        cwe_cve_references=["CWE-200"],
                        owasp_mapping="A05:2021 - Security Misconfiguration",
                        mitre_attack_mapping=mitre_dns,
                        reproduction_steps=[f"Run authorized check: dig @{obs.nameserver} {target} AXFR"],
                        potential_impact="Exposes the complete internal/external DNS zone topology and host inventory to unauthorized parties.",
                        remediation="Restrict AXFR/IXFR transfers via allow-transfer ACLs + TSIG keys exclusively to authorized secondary nameservers.",
                        validation_status="Confirmed",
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

        target_host = self.validate_scope_and_target(scope, cfg)

        avail = await self.check_availability()
        if not avail.available:
            return ToolExecutionResult(
                tool_name="dig",
                assessment_id=assessment_id,
                target=target_host,
                status="unavailable",
                version=None,
                started_at=started_iso,
                finished_at=self.utc_now_iso(),
                duration_seconds=round(time.perf_counter() - t0, 3),
                progress=0,
                errors=[avail.status_message or "dig is not installed."],
            )

        binary, use_wsl = self._resolve_execution_mode()
        is_ip = self._is_ip_literal(target_host)
        per_query_timeout = float(cfg.get("per_query_timeout", 8.0))
        custom_ns = cfg.get("nameserver")
        ns_arg = [f"@{str(custom_ns).strip()}"] if custom_ns else []

        observations: List[DnsQueryObservation] = []
        commands_executed: List[List[str]] = []
        errors: List[str] = []
        raw_log_sections: List[str] = []
        dkim_selectors: List[str] = []

        if is_ip:
            q_start = time.perf_counter()
            argv = [binary, "+time=3", "+tries=1", *ns_arg, "-x", target_host]
            res, red_cmd = await self.run_safe_command(
                argv, use_wsl_runtime=use_wsl, timeout=per_query_timeout, cancel_event=cancel_event
            )
            commands_executed.append(red_cmd)
            out_txt, err_txt = self.decode_result_streams(res)
            raw_log_sections.append(f"=== PTR (-x {target_host}) ===\n{out_txt}")
            parsed_ptr = parse_dig_output(out_txt, target_host, "PTR")
            observations.append(
                self._build_observation(
                    assessment_id=assessment_id,
                    target_domain=target_host,
                    query_type="PTR",
                    query_name=target_host,
                    parsed=parsed_ptr,
                    raw_text=out_txt,
                    duration_ms=round((time.perf_counter() - q_start) * 1000, 2),
                    timed_out=(res.status == "timed_out"),
                    error_msg=res.error if res.status in ("failed", "timed_out") and not out_txt else (err_txt or None),
                )
            )
        else:
            record_types: Sequence[str] = [
                str(r).upper() for r in (cfg.get("record_types") or STANDARD_RECORD_TYPES)
            ]
            include_dnssec = bool(cfg.get("include_dnssec", True))
            is_local_alias = target_host in ("localhost", "localhost.localdomain")
            include_trace = bool(cfg.get("include_trace", True)) and not is_local_alias
            include_dmarc = bool(cfg.get("include_dmarc", cfg.get("record_types") is None)) and not is_local_alias
            dkim_selectors = [
                str(s).strip()
                for s in (cfg.get("dkim_selectors") or [])
                if str(s).strip() and _SELECTOR_RE.match(str(s).strip())
            ][:8]

            # 1. Standard record queries (A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, DNSKEY)
            for rtype in record_types:
                if cancel_event and cancel_event.is_set():
                    break
                q_start = time.perf_counter()
                argv = [binary, "+time=3", "+tries=1", *ns_arg, target_host, rtype]
                res, red_cmd = await self.run_safe_command(
                    argv, use_wsl_runtime=use_wsl, timeout=per_query_timeout, cancel_event=cancel_event
                )
                commands_executed.append(red_cmd)
                out_txt, err_txt = self.decode_result_streams(res)
                raw_log_sections.append(f"=== dig {target_host} {rtype} ===\n{out_txt}")

                parsed_q = parse_dig_output(out_txt, target_host, rtype)
                observations.append(
                    self._build_observation(
                        assessment_id=assessment_id,
                        target_domain=target_host,
                        query_type=rtype,
                        query_name=target_host,
                        parsed=parsed_q,
                        raw_text=out_txt,
                        duration_ms=round((time.perf_counter() - q_start) * 1000, 2),
                        timed_out=(res.status == "timed_out"),
                        error_msg=res.error if res.status == "timed_out" else (err_txt if parsed_q["query_status"] == "error" and err_txt else None),
                    )
                )

            # 2. dig +dnssec TARGET A
            if include_dnssec and not (cancel_event and cancel_event.is_set()):
                q_start = time.perf_counter()
                argv = [binary, "+dnssec", "+time=3", "+tries=1", *ns_arg, target_host, "A"]
                res, red_cmd = await self.run_safe_command(
                    argv, use_wsl_runtime=use_wsl, timeout=per_query_timeout, cancel_event=cancel_event
                )
                commands_executed.append(red_cmd)
                out_txt, err_txt = self.decode_result_streams(res)
                raw_log_sections.append(f"=== dig +dnssec {target_host} A ===\n{out_txt}")
                parsed_ds = parse_dig_output(out_txt, target_host, "A")
                observations.append(
                    self._build_observation(
                        assessment_id=assessment_id,
                        target_domain=target_host,
                        query_type="A+DNSSEC",
                        query_name=target_host,
                        parsed=parsed_ds,
                        raw_text=out_txt,
                        duration_ms=round((time.perf_counter() - q_start) * 1000, 2),
                        timed_out=(res.status == "timed_out"),
                        error_msg=res.error if res.status == "timed_out" else (err_txt or None),
                    )
                )

            # 3. DMARC Lookup (_dmarc.<domain> TXT)
            if include_dmarc and not (cancel_event and cancel_event.is_set()):
                dmarc_name = f"_dmarc.{target_host}"
                q_start = time.perf_counter()
                argv = [binary, "+time=3", "+tries=1", *ns_arg, dmarc_name, "TXT"]
                res, red_cmd = await self.run_safe_command(
                    argv, use_wsl_runtime=use_wsl, timeout=per_query_timeout, cancel_event=cancel_event
                )
                commands_executed.append(red_cmd)
                out_txt, err_txt = self.decode_result_streams(res)
                raw_log_sections.append(f"=== dig {dmarc_name} TXT ===\n{out_txt}")
                parsed_dm = parse_dig_output(out_txt, dmarc_name, "TXT")
                observations.append(
                    self._build_observation(
                        assessment_id=assessment_id,
                        target_domain=target_host,
                        query_type="DMARC",
                        query_name=dmarc_name,
                        parsed=parsed_dm,
                        raw_text=out_txt,
                        duration_ms=round((time.perf_counter() - q_start) * 1000, 2),
                        timed_out=(res.status == "timed_out"),
                        error_msg=res.error if res.status == "timed_out" else (err_txt or None),
                    )
                )

            # 4. Authorised/Provided DKIM Selector Lookups (<selector>._domainkey.<domain> TXT)
            for sel in dkim_selectors:
                if cancel_event and cancel_event.is_set():
                    break
                dkim_name = f"{sel}._domainkey.{target_host}"
                q_start = time.perf_counter()
                argv = [binary, "+time=3", "+tries=1", *ns_arg, dkim_name, "TXT"]
                res, red_cmd = await self.run_safe_command(
                    argv, use_wsl_runtime=use_wsl, timeout=per_query_timeout, cancel_event=cancel_event
                )
                commands_executed.append(red_cmd)
                out_txt, err_txt = self.decode_result_streams(res)
                raw_log_sections.append(f"=== dig {dkim_name} TXT ===\n{out_txt}")
                parsed_dk = parse_dig_output(out_txt, dkim_name, "TXT")
                observations.append(
                    self._build_observation(
                        assessment_id=assessment_id,
                        target_domain=target_host,
                        query_type=f"DKIM:{sel}",
                        query_name=dkim_name,
                        parsed=parsed_dk,
                        raw_text=out_txt,
                        duration_ms=round((time.perf_counter() - q_start) * 1000, 2),
                        timed_out=(res.status == "timed_out"),
                        error_msg=res.error if res.status == "timed_out" else (err_txt or None),
                    )
                )

            # 5. dig +trace TARGET
            if include_trace and not (cancel_event and cancel_event.is_set()):
                q_start = time.perf_counter()
                trace_timeout = max(per_query_timeout, 15.0)
                argv = [binary, "+trace", "+time=2", "+tries=1", target_host]
                res, red_cmd = await self.run_safe_command(
                    argv, use_wsl_runtime=use_wsl, timeout=trace_timeout, cancel_event=cancel_event
                )
                commands_executed.append(red_cmd)
                out_txt, _ = self.decode_result_streams(res)
                raw_log_sections.append(f"=== dig +trace {target_host} ===\n{out_txt}")
                parsed_tr = parse_dig_trace_output(out_txt, target_host)
                timed_out_no_data = res.status == "timed_out" and not parsed_tr["record_values"]
                observations.append(
                    DnsQueryObservation(
                        assessment_id=assessment_id,
                        target_domain=target_host,
                        query_type="TRACE",
                        dns_query_type="TRACE",
                        query_name=target_host,
                        dns_response="TIMEOUT" if timed_out_no_data else parsed_tr["dns_response"],
                        record_values=parsed_tr["record_values"],
                        dns_answer=parsed_tr["record_values"],
                        records_detailed=parsed_tr["hops"],
                        nameserver=parsed_tr["nameserver"],
                        dnssec_status=parsed_tr["dnssec_status"],
                        dnssec_info=parsed_tr["dnssec_info"],
                        query_status="timed_out" if timed_out_no_data else parsed_tr["query_status"],
                        execution_status="timed_out" if timed_out_no_data else parsed_tr["query_status"],
                        raw_response=redact_text(out_txt)[:12000],
                        duration_ms=round((time.perf_counter() - q_start) * 1000, 2),
                        error=res.error if timed_out_no_data else None,
                        errors=[res.error] if (timed_out_no_data and res.error) else [],
                    )
                )

            # 6. Authorized Zone Transfer (AXFR) — ONLY when explicitly authorised
            if scope.authorize_zone_transfer and not (cancel_event and cancel_event.is_set()):
                ns_obs = next((o for o in observations if o.query_type == "NS"), None)
                ns_targets = [ns.rstrip(".") for ns in (ns_obs.record_values if ns_obs else []) if ns.strip()][:2]
                for ns_host in ns_targets:
                    if not re.match(r"^[A-Za-z0-9.-]+$", ns_host) or ns_host.startswith("-"):
                        continue
                    q_start = time.perf_counter()
                    argv = [binary, "+time=4", "+tries=1", f"@{ns_host}", target_host, "AXFR"]
                    res, red_cmd = await self.run_safe_command(
                        argv, use_wsl_runtime=use_wsl, timeout=10.0, cancel_event=cancel_event
                    )
                    commands_executed.append(red_cmd)
                    out_txt, _ = self.decode_result_streams(res)
                    raw_log_sections.append(f"=== dig @{ns_host} {target_host} AXFR ===\n{out_txt}")
                    parsed_axfr = parse_dig_output(out_txt, target_host, "AXFR")
                    observations.append(
                        self._build_observation(
                            assessment_id=assessment_id,
                            target_domain=target_host,
                            query_type=f"AXFR@{ns_host}",
                            query_name=target_host,
                            parsed=parsed_axfr,
                            raw_text=out_txt,
                            duration_ms=round((time.perf_counter() - q_start) * 1000, 2),
                            timed_out=(res.status == "timed_out"),
                        )
                    )

        if cancel_event and cancel_event.is_set():
            return ToolExecutionResult(
                tool_name="dig",
                assessment_id=assessment_id,
                target=target_host,
                status="cancelled",
                version=avail.version,
                started_at=started_iso,
                finished_at=self.utc_now_iso(),
                duration_seconds=round(time.perf_counter() - t0, 3),
                progress=0,
                commands_executed=commands_executed,
                errors=["DNS collection cancelled by user."],
            )

        # Build structured DNS summary & hostname->IP resolution mapping
        by_type = {o.query_type: o for o in observations}
        ipv4_list = [target_host] if (is_ip and ":" not in target_host) else _extract_ip_literals(
            by_type.get("A").record_values if "A" in by_type else [], 4
        )
        ipv6_list = [target_host] if (is_ip and ":" in target_host) else _extract_ip_literals(
            by_type.get("AAAA").record_values if "AAAA" in by_type else [], 6
        )
        cname_chain: List[str] = []
        for o_key in ("CNAME", "A", "AAAA"):
            obs_c = by_type.get(o_key)
            if obs_c:
                for rd in obs_c.records_detailed:
                    if rd.get("type") == "CNAME":
                        cn = str(rd.get("value", "")).rstrip(".")
                        if cn and cn not in cname_chain:
                            cname_chain.append(cn)

        if target_host in ("localhost", "localhost.localdomain") and not ipv4_list:
            ipv4_list = ["127.0.0.1"]

        a_rcode = by_type.get("A").dns_response if "A" in by_type else ""
        resolution_failed = (not is_ip) and (len(ipv4_list) == 0 and len(ipv6_list) == 0)
        resolution_error = (
            f"DNS resolution for '{target_host}' returned no IPv4/IPv6 addresses (RCODE: {a_rcode or 'NO_ANSWER'})."
            if resolution_failed
            else None
        )

        dmarc_obs = by_type.get("DMARC")
        dkim_obs_list = [o for o in observations if o.query_type.startswith("DKIM:")]

        evidence_files: List[str] = []
        raw_combined = "\n\n".join(raw_log_sections)
        if raw_log_sections:
            evidence_files.append(self.write_evidence_file(assessment_id, "dig_raw.txt", raw_combined))

        structured = {
            "assessment_id": assessment_id,
            "target": target_host,
            "target_domain": target_host,
            "is_ip_literal": is_ip,
            "zone_transfer_authorized": scope.authorize_zone_transfer,
            "resolution_summary": {
                "hostname": target_host,
                "ipv4_addresses": ipv4_list,
                "ipv6_addresses": ipv6_list,
                "cname_chain": cname_chain,
                "resolved": not resolution_failed,
                "resolution_error": resolution_error,
            },
            "records_by_type": {
                "A": ipv4_list,
                "AAAA": ipv6_list,
                "CNAME": cname_chain,
                "MX": by_type["MX"].mx_records if "MX" in by_type else [],
                "NS": by_type["NS"].record_values if "NS" in by_type else [],
                "TXT": by_type["TXT"].record_values if "TXT" in by_type else [],
                "SOA": by_type["SOA"].soa_record if "SOA" in by_type else None,
                "CAA": by_type["CAA"].caa_records if "CAA" in by_type else [],
                "DNSKEY": by_type["DNSKEY"].record_values if "DNSKEY" in by_type else [],
                "DMARC": dmarc_obs.record_values if dmarc_obs else [],
                "DKIM": {
                    o.query_type.split(":", 1)[1]: o.record_values for o in dkim_obs_list
                },
            },
            "dnssec_summary": {
                "status": by_type["A+DNSSEC"].dnssec_status if "A+DNSSEC" in by_type else "not_checked",
                "ad_flag": bool(by_type["A+DNSSEC"].dnssec_info.get("ad_flag")) if "A+DNSSEC" in by_type else False,
                "rrsig_present": bool(by_type["A+DNSSEC"].dnssec_info.get("rrsig_present")) if "A+DNSSEC" in by_type else False,
                "dnskey_count": len(by_type["DNSKEY"].record_values) if "DNSKEY" in by_type else 0,
            },
            "dkim_note": (
                f"Queried {len(dkim_selectors)} explicit DKIM selector(s): {', '.join(dkim_selectors)}."
                if dkim_selectors
                else "No DKIM selector specified; DKIM records require an explicit or discovered selector name (<selector>._domainkey)."
            ),
            "queries": [obs.model_dump() for obs in observations],
            "total_queries": len(observations),
        }
        evidence_files.append(self.write_evidence_file(assessment_id, "dig_parsed.json", structured))

        findings = self._normalize_findings(assessment_id, target_host, observations, is_ip)
        for obs in observations:
            if obs.error and obs.query_status in ("error", "timed_out"):
                errors.append(f"{obs.query_type}: {obs.error}")

        all_failed = bool(observations) and all(o.query_status in ("error", "timed_out") for o in observations)
        final_status = "failed" if all_failed else ("partial" if errors else "completed")

        return ToolExecutionResult(
            tool_name="dig",
            assessment_id=assessment_id,
            target=target_host,
            status=final_status,
            version=avail.version,
            started_at=started_iso,
            finished_at=self.utc_now_iso(),
            duration_seconds=round(time.perf_counter() - t0, 3),
            progress=100,
            commands_executed=commands_executed,
            findings=findings,
            severity_distribution=compute_severity_distribution(findings),
            structured_data=structured,
            evidence_files=evidence_files,
            errors=errors,
        )


dig_service = DigService()
