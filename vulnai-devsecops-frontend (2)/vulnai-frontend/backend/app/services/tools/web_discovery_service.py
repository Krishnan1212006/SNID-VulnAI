"""
Separate Authorised Website-Wide URL & Endpoint Discovery Service (web_discovery_service).

Why separate from Nmap:
Nmap assesses hosts, IP addresses, ports, service versions, and root HTTP/TLS banners—it does
not crawl website pages, directories, or application routes. Conversely, discovered URLs must
never be fed back into Nmap as separate hosts.

Capabilities:
1. Reuses `analyze_target_http` (`app/services/http_analyzer.py`) for baseline status, redirect
   chain, and wildcard/catch-all routing detection.
2. Performs bounded, strictly same-hostname HTML link, robots.txt, and sitemap.xml crawling
   via `httpx` + `BeautifulSoup`, collecting paths, HTTP status codes, redirects, and `<title>`.
3. Optionally runs WSL Kali `Gobuster` (`app/parsers/gobuster_parser.py` + `WORDLIST_PATH`) when
   available and enabled, skipping noisy brute-forcing if catch-all wildcard routing is active.
4. Preserves strict `URL <-> hostname <-> resolved_ips <-> Nmap service port` correlation and
   refuses to crawl outside the authorised scope.
"""

from __future__ import annotations

import asyncio
import re
import shutil
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup
import httpx

from app.core.paths import SCAN_RESULTS_ROOT, WORDLIST_PATH
from app.parsers.gobuster_parser import ADMIN_PATHS, CRITICAL_PATHS, GOBUSTER_LINE
from app.schemas.assessment import (
    AssessmentFinding,
    AssessmentTargetScope,
    WebDiscoveryResult,
)
from app.services.http_analyzer import analyze_target_http
from app.services.mitre_attack import map_finding_to_mitre
from app.services.redaction import redact_text
from app.services.scanner_runtime import decode_output, scanner_runtime
from app.services.tools.base import ScopeAuthorizationGuard, build_finding_id

DEFAULT_SEED_PATHS: Tuple[str, ...] = (
    "/",
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/api",
    "/health",
    "/login",
)


def _windows_to_wsl_path(win_path: Path) -> Optional[str]:
    raw = str(win_path.resolve())
    m = re.match(r"^([A-Za-z]):\\(.*)$", raw)
    if not m:
        return None
    return f"/mnt/{m.group(1).lower()}/{m.group(2).replace('\\', '/')}"


def _extract_title(html_text: str) -> Optional[str]:
    if not html_text:
        return None
    try:
        soup = BeautifulSoup(html_text[:32000], "html.parser")
        if soup.title and soup.title.string:
            return " ".join(soup.title.string.strip().split())[:180]
    except Exception:
        pass
    return None


def _classify_path_kind(path: str, content_type: str) -> str:
    clean = path.rstrip("/")
    if not clean or path.endswith("/"):
        return "directory"
    last_seg = clean.rsplit("/", 1)[-1]
    if "/api" in path.lower() or "json" in (content_type or "").lower():
        return "api_endpoint"
    if "." in last_seg:
        return "file_or_page"
    return "endpoint"


class WebDiscoveryService:
    """Authorised website URL, directory, and application endpoint discovery engine."""

    async def check_status(self) -> Dict[str, Any]:
        gobuster_avail = False
        gobuster_ver: Optional[str] = None
        use_wsl = scanner_runtime.uses_wsl
        cmd = ["gobuster", "-h"]
        res = await scanner_runtime.run_streaming_command(
            scanner_runtime.wrap_runtime_command(cmd) if use_wsl else cmd,
            timeout=6.0,
        )
        out = decode_output((res.stdout or b"") + b"\n" + (res.stderr or b""))
        m = re.search(r"VERSION:\s*([0-9][0-9A-Za-z._-]*)", out, re.IGNORECASE)
        if m or "/gobuster" in (shutil.which("gobuster") or ""):
            gobuster_avail = True
            gobuster_ver = m.group(1) if m else "installed"

        return {
            "stage": "web_discovery",
            "available": True,
            "crawler_engine": "httpx + BeautifulSoup (built-in authorised same-host crawler)",
            "gobuster_available": gobuster_avail,
            "gobuster_version": gobuster_ver,
            "wordlist_available": WORDLIST_PATH.is_file(),
        }

    @staticmethod
    def _select_base_urls(
        target_raw: str,
        target_hostname: str,
        nmap_structured: Optional[Dict[str, Any]],
    ) -> Tuple[List[str], List[Dict[str, Any]]]:
        """
        Determine reachable HTTP/HTTPS base URLs correlated with Nmap open web services.
        Never exposes or probes out-of-scope hosts.
        """
        correlated_services: List[Dict[str, Any]] = []
        base_urls: List[str] = []

        if "://" in target_raw:
            parsed = urlsplit(target_raw.strip())
            scheme = parsed.scheme.lower()
            netloc = parsed.netloc
            if scheme in ("http", "https") and netloc:
                base_urls.append(f"{scheme}://{netloc}")

        if nmap_structured:
            for hm in nmap_structured.get("http_metadata", []):
                port = int(hm.get("port", 0))
                scheme = str(hm.get("scheme", "http"))
                default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
                u = f"{scheme}://{target_hostname}" if default_port else f"{scheme}://{target_hostname}:{port}"
                if u not in base_urls:
                    base_urls.append(u)
                correlated_services.append(
                    {
                        "hostname": target_hostname,
                        "target_ip": hm.get("target_ip", ""),
                        "port": port,
                        "scheme": scheme,
                        "service": hm.get("service", scheme),
                        "server_header": hm.get("server_header"),
                    }
                )

            if not base_urls:
                fw = nmap_structured.get("firewall_visibility", {})
                for op in fw.get("open_ports", []):
                    p_num = int(op.get("port", 0))
                    svc = str(op.get("service", "")).lower()
                    if p_num in (80, 443, 3000, 5000, 5173, 8000, 8080, 8443) or "http" in svc:
                        scheme = "https" if (p_num in (443, 8443) or "https" in svc or "ssl" in svc) else "http"
                        default_port = (scheme == "http" and p_num == 80) or (scheme == "https" and p_num == 443)
                        u = f"{scheme}://{target_hostname}" if default_port else f"{scheme}://{target_hostname}:{p_num}"
                        if u not in base_urls:
                            base_urls.append(u)
                        correlated_services.append(
                            {
                                "hostname": target_hostname,
                                "target_ip": op.get("target_ip", ""),
                                "port": p_num,
                                "scheme": scheme,
                                "service": op.get("service", scheme),
                            }
                        )

        if not base_urls:
            base_urls = [f"https://{target_hostname}", f"http://{target_hostname}"]

        return base_urls[:3], correlated_services

    async def discover(
        self,
        assessment_id: str,
        scope: AssessmentTargetScope,
        *,
        resolved_ips: Optional[List[str]] = None,
        nmap_structured: Optional[Dict[str, Any]] = None,
        config: Optional[Dict[str, Any]] = None,
        cancel_event: Optional[asyncio.Event] = None,
    ) -> Tuple[WebDiscoveryResult, List[AssessmentFinding]]:
        """
        Execute strictly scope-bounded URL/directory/endpoint discovery and correlate with Nmap/dig.
        """
        cfg = config or {}
        started_iso = datetime.now(timezone.utc).isoformat()
        t0 = time.perf_counter()

        target_hostname = ScopeAuthorizationGuard.validate(scope)
        max_pages = max(5, min(60, int(cfg.get("max_pages", 25))))
        enable_gobuster = bool(cfg.get("enable_gobuster", False))
        req_timeout = float(cfg.get("request_timeout", 5.0))

        base_urls, correlated_services = self._select_base_urls(
            scope.target, target_hostname, nmap_structured
        )
        primary_base = base_urls[0]
        engines_used = ["python_http_crawler"]
        errors: List[str] = []
        endpoints: List[Dict[str, Any]] = []
        seen_urls: Set[str] = set()
        scope_skipped = 0

        # 1. Baseline & Wildcard Catch-All Check using existing http_analyzer
        baseline = await analyze_target_http(primary_base, timeout=req_timeout)
        active_base = primary_base
        if baseline.get("status_code") is None and len(base_urls) > 1:
            alt = await analyze_target_http(base_urls[1], timeout=req_timeout)
            if alt.get("status_code") is not None:
                baseline = alt
                active_base = base_urls[1]

        wildcard_detected = bool(baseline.get("wildcard_detected", False))
        wildcard_note = str(baseline.get("wildcard_behavior_note") or "")

        # 2. Controlled Same-Host BFS Crawler (seed paths + robots.txt + sitemap.xml + <a href>)
        queue: deque[str] = deque()
        for sp in DEFAULT_SEED_PATHS:
            queue.append(urljoin(active_base + "/", sp.lstrip("/")) if sp != "/" else active_base + "/")

        parsed_active = urlsplit(active_base)
        allowed_host = (parsed_active.hostname or target_hostname).lower()

        async with httpx.AsyncClient(
            timeout=req_timeout,
            follow_redirects=False,
            verify=False,
            headers={"User-Agent": "VulnAI-Authorised-WebDiscovery/2.0"},
        ) as client:
            while queue and len(endpoints) < max_pages:
                if cancel_event and cancel_event.is_set():
                    break
                current_url = queue.popleft()
                norm_p = urlsplit(current_url)
                clean_url = urlunsplit((norm_p.scheme, norm_p.netloc, norm_p.path or "/", "", ""))
                if clean_url in seen_urls:
                    continue
                if (norm_p.hostname or "").lower() != allowed_host:
                    scope_skipped += 1
                    continue
                seen_urls.add(clean_url)

                try:
                    resp = await client.get(clean_url)
                except Exception as exc:
                    if clean_url.rstrip("/") == active_base.rstrip("/"):
                        errors.append(f"Root HTTP connection to {active_base} failed: {type(exc).__name__}")
                    continue

                status_code = resp.status_code
                location = resp.headers.get("location")
                redirect_target: Optional[str] = None
                if location:
                    resolved_loc = urljoin(clean_url, location)
                    loc_host = (urlsplit(resolved_loc).hostname or "").lower()
                    redirect_target = resolved_loc
                    if loc_host == allowed_host and resolved_loc not in seen_urls and len(queue) < max_pages * 2:
                        queue.append(resolved_loc)
                    elif loc_host and loc_host != allowed_host:
                        scope_skipped += 1

                # Skip obvious 404 misses other than root
                if status_code == 404 and (norm_p.path or "/") != "/":
                    continue

                ctype = resp.headers.get("content-type", "")
                body_text = resp.text[:40000] if ("html" in ctype.lower() or "xml" in ctype.lower() or "text" in ctype.lower()) else ""
                page_title = _extract_title(body_text) if "html" in ctype.lower() else None

                endpoints.append(
                    {
                        "url": clean_url,
                        "hostname": allowed_host,
                        "path": norm_p.path or "/",
                        "kind": _classify_path_kind(norm_p.path or "/", ctype),
                        "status_code": status_code,
                        "redirect_to": redirect_target,
                        "page_title": page_title,
                        "content_type": ctype.split(";", 1)[0].strip() if ctype else "",
                        "content_length": len(resp.content),
                        "reachable": 200 <= status_code < 400 or status_code in (401, 403),
                        "source": "http_crawler",
                    }
                )

                # Parse robots.txt directives for same-host paths
                if (norm_p.path or "").lower() == "/robots.txt" and status_code == 200:
                    for rline in body_text.splitlines():
                        m_rob = re.match(r"^\s*(?:Allow|Disallow|Sitemap)\s*:\s*(\S+)", rline, re.IGNORECASE)
                        if m_rob:
                            cand = urljoin(active_base + "/", m_rob.group(1).strip())
                            if (urlsplit(cand).hostname or "").lower() == allowed_host and len(queue) < max_pages * 2:
                                queue.append(cand)

                # Parse sitemap.xml <loc> entries strictly within allowed_host
                elif (norm_p.path or "").lower().endswith("sitemap.xml") and status_code == 200:
                    for m_loc in re.finditer(r"<loc>\s*([^<\s]+)\s*</loc>", body_text, re.IGNORECASE):
                        cand = m_loc.group(1).strip()
                        if (urlsplit(cand).hostname or "").lower() == allowed_host:
                            if len(queue) < max_pages * 2:
                                queue.append(cand)
                        else:
                            scope_skipped += 1

                # Parse HTML anchor & form links strictly within allowed_host
                elif "html" in ctype.lower() and body_text:
                    try:
                        soup = BeautifulSoup(body_text, "html.parser")
                        for tag, attr in (("a", "href"), ("form", "action")):
                            for el in soup.find_all(tag):
                                raw_ref = el.get(attr)
                                if not raw_ref or str(raw_ref).startswith(("javascript:", "mailto:", "tel:", "#")):
                                    continue
                                cand = urljoin(clean_url, str(raw_ref).strip())
                                c_split = urlsplit(cand)
                                if c_split.scheme not in ("http", "https"):
                                    continue
                                if (c_split.hostname or "").lower() == allowed_host:
                                    if len(queue) < max_pages * 2:
                                        queue.append(cand)
                                else:
                                    scope_skipped += 1
                    except Exception:
                        pass

        # 3. Optional WSL Kali Gobuster directory discovery using existing wordlist & parser regex
        if (
            enable_gobuster
            and not wildcard_detected
            and WORDLIST_PATH.is_file()
            and not (cancel_event and cancel_event.is_set())
        ):
            use_wsl = scanner_runtime.uses_wsl
            wl_arg = _windows_to_wsl_path(WORDLIST_PATH) if use_wsl else str(WORDLIST_PATH)
            if wl_arg:
                gb_cmd = [
                    "gobuster",
                    "dir",
                    "-u",
                    active_base,
                    "-w",
                    wl_arg,
                    "-t",
                    "10",
                    "-q",
                    "--no-error",
                    "--timeout",
                    "4s",
                ]
                gb_res = await scanner_runtime.run_streaming_command(
                    scanner_runtime.wrap_runtime_command(gb_cmd) if use_wsl else gb_cmd,
                    cancel_event=cancel_event,
                    timeout=35.0,
                )
                gb_out = decode_output(gb_res.stdout or b"")
                if gb_out:
                    engines_used.append("gobuster")
                    for match in GOBUSTER_LINE.finditer(gb_out):
                        p_raw = match.group(1).strip()
                        sc = int(match.group(2))
                        sz = int(match.group(3)) if match.group(3) and match.group(3).isdigit() else 0
                        redir = match.group(4) or None
                        clean_path = p_raw if p_raw.startswith("/") else f"/{p_raw}"
                        full_u = f"{active_base.rstrip('/')}{clean_path}"
                        if full_u not in seen_urls and len(endpoints) < max_pages + 30:
                            seen_urls.add(full_u)
                            endpoints.append(
                                {
                                    "url": full_u,
                                    "hostname": allowed_host,
                                    "path": clean_path,
                                    "kind": _classify_path_kind(clean_path, ""),
                                    "status_code": sc,
                                    "redirect_to": redir,
                                    "page_title": None,
                                    "content_type": "",
                                    "content_length": sz,
                                    "reachable": 200 <= sc < 400 or sc in (401, 403),
                                    "source": "gobuster",
                                }
                            )

        finished_iso = datetime.now(timezone.utc).isoformat()
        duration_s = round(time.perf_counter() - t0, 3)

        # Save Web Discovery evidence file inside isolated assessment folder
        ev_dir = (SCAN_RESULTS_ROOT / "assessments" / assessment_id / "web_discovery").resolve()
        ev_dir.mkdir(parents=True, exist_ok=True)

        result = WebDiscoveryResult(
            assessment_id=assessment_id,
            target_hostname=target_hostname,
            base_url=active_base,
            resolved_ips=resolved_ips or [],
            correlated_services=correlated_services,
            engines_used=engines_used,
            wildcard_routing_detected=wildcard_detected,
            wildcard_note=wildcard_note,
            total_discovered=len(endpoints),
            endpoints=endpoints,
            scope_skipped_urls=scope_skipped,
            started_at=started_iso,
            finished_at=finished_iso,
            duration_seconds=duration_s,
            status="completed" if endpoints else ("failed" if errors else "empty"),
            errors=errors,
        )
        (ev_dir / "web_discovery.json").write_text(
            redact_text(result.model_dump_json(indent=2)), encoding="utf-8"
        )

        # Normalise discoveries into 20-field AssessmentFinding items
        findings: List[AssessmentFinding] = []
        mitre_web = map_finding_to_mitre(
            {"title": "Active Scanning: Wordlist Scanning", "category": "Reconnaissance", "tool": "gobuster"}
        )
        if endpoints:
            findings.append(
                AssessmentFinding(
                    finding_id=build_finding_id(assessment_id, "web_discovery", f"url-inventory:{target_hostname}"),
                    assessment_id=assessment_id,
                    target=target_hostname,
                    tool_name="web_discovery",
                    title=f"Website URL & Endpoint Discovery ({len(endpoints)} in-scope path(s) mapped on {active_base})",
                    description=(
                        f"Authorised same-host Web Discovery mapped {len(endpoints)} accessible path(s)/endpoint(s) "
                        f"on {active_base} (correlated IPs: {resolved_ips or ['N/A']}, skipped {scope_skipped} out-of-scope links)."
                    ),
                    category="Website Attack Surface Discovery",
                    severity="Informational",
                    confidence="High",
                    confidence_score=93,
                    evidence={
                        "base_url": active_base,
                        "hostname": target_hostname,
                        "resolved_ips": resolved_ips or [],
                        "correlated_services": correlated_services,
                        "sample_paths": [
                            {"path": e["path"], "status_code": e["status_code"], "title": e["page_title"]}
                            for e in endpoints[:15]
                        ],
                    },
                    affected_component=active_base,
                    cwe_cve_references=[],
                    owasp_mapping=None,
                    mitre_attack_mapping=mitre_web,
                    reproduction_steps=[f"Inspect discovered application paths on {active_base} within authorised scope."],
                    potential_impact="Mapped endpoints define the reachable HTTP application surface for access-control review.",
                    remediation="Ensure internal/admin routes enforce authentication and remove unused debug or legacy paths.",
                    validation_status="Informational",
                )
            )

        for ep in endpoints:
            p_low = str(ep["path"]).lower()
            sc = int(ep["status_code"])
            if sc not in (200, 204, 301, 302, 307, 401, 403):
                continue
            for crit_key, crit_desc in CRITICAL_PATHS.items():
                if crit_key in p_low and sc == 200 and not wildcard_detected:
                    findings.append(
                        AssessmentFinding(
                            finding_id=build_finding_id(assessment_id, "web_discovery", f"crit-path:{ep['path']}"),
                            assessment_id=assessment_id,
                            target=target_hostname,
                            tool_name="web_discovery",
                            title=f"Potentially Sensitive Web Resource Accessible: {ep['path']} (HTTP {sc})",
                            description=f"{crit_desc}. Observed HTTP {sc} ({ep['content_length']} bytes) at {ep['url']}.",
                            category="Information Disclosure",
                            severity="High",
                            confidence="Medium",
                            confidence_score=76,
                            evidence=ep,
                            affected_component=ep["url"],
                            cwe_cve_references=["CWE-538"],
                            owasp_mapping="A05:2021 - Security Misconfiguration",
                            mitre_attack_mapping=mitre_web,
                            reproduction_steps=[f"Verify response contents of {ep['url']} manually to rule out custom error pages."],
                            potential_impact="Exposed configuration or repository metadata can leak credentials and source code.",
                            remediation=f"Deny public HTTP access to {ep['path']} at the web server or reverse proxy.",
                            validation_status="Potential",
                        )
                    )
                    break
            for adm_key, adm_desc in ADMIN_PATHS.items():
                if p_low == adm_key or p_low.startswith(f"{adm_key}/"):
                    findings.append(
                        AssessmentFinding(
                            finding_id=build_finding_id(assessment_id, "web_discovery", f"admin-path:{ep['path']}"),
                            assessment_id=assessment_id,
                            target=target_hostname,
                            tool_name="web_discovery",
                            title=f"Management / Documentation Endpoint Discovered: {ep['path']} (HTTP {sc})",
                            description=f"{adm_desc} reachable at {ep['url']} (HTTP {sc}).",
                            category="Attack Surface & Access Control",
                            severity="Low" if sc in (401, 403) else "Medium",
                            confidence="High",
                            confidence_score=85,
                            evidence=ep,
                            affected_component=ep["url"],
                            cwe_cve_references=["CWE-200"],
                            owasp_mapping="A01:2021 - Broken Access Control",
                            mitre_attack_mapping=mitre_web,
                            reproduction_steps=[f"Check authentication and network ACLs protecting {ep['url']}."],
                            potential_impact="Publicly reachable administrative or API schema endpoints expand brute-force and enumeration surface.",
                            remediation="Restrict administrative and Swagger/debug consoles to VPN/internal management subnets and require MFA.",
                            validation_status="Potential",
                        )
                    )
                    break

        return result, findings


web_discovery_service = WebDiscoveryService()
