#!/usr/bin/env python3
"""
CyberFeed Automated Daily Threat Intelligence Pipeline.

Fetches the last 24 hours of cybersecurity advisories from:
  1. CISA Known Exploited Vulnerabilities (KEV) JSON
  2. NVD Recent CVEs (API v2.0)
  3. NIST Cybersecurity RSS
  4. The Hacker News RSS
  5. BleepingComputer RSS

Uses the google-genai SDK (gemini-3.5-flash-lite by default) with Structured Outputs
to categorize items into 6 core cybersecurity domains, extract CVSS,
affected tech, MITRE ATT&CK TTPs, and NIST/ISO/OWASP controls,
link related entities, and merge into public/data/brain-map.json
while retaining a rolling 30-day archive.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import random
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal, Optional

import feedparser
import requests
from dateutil import parser as date_parser
from google import genai
from google.genai import errors as genai_errors
from google.genai import types
from pydantic import BaseModel, Field

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("cyberfeed")

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_FILE = REPO_ROOT / "public" / "data" / "brain-map.json"

REQUEST_TIMEOUT = 25
USER_AGENT = "CyberFeed-ThreatIntel-Bot/1.0 (+https://github.com/)"

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NIST_RSS_URL = "https://www.nist.gov/blogs/cybersecurity-insights/rss.xml"
THN_RSS_URL = "https://feeds.feedburner.com/TheHackersNews"
BLEEPING_RSS_URL = "https://www.bleepingcomputer.com/feed/"
SHODAN_COUNT_URL = "https://api.shodan.io/shodan/host/count"
EPSS_API_URL = "https://api.first.org/data/v1/epss"

SHODAN_WATCHED_PORTS: list[dict[str, str]] = [
    {"port": "22", "label": "SSH", "query": "port:22"},
    {"port": "443", "label": "HTTPS / Web", "query": "port:443"},
    {"port": "445", "label": "SMB", "query": "port:445"},
    {"port": "3389", "label": "RDP", "query": "port:3389"},
    {"port": "6379", "label": "Redis", "query": "port:6379"},
    {"port": "8080", "label": "HTTP Proxy / Admin", "query": "port:8080"},
    {"port": "11434", "label": "Ollama AI API", "query": "port:11434"},
    {"port": "27017", "label": "MongoDB", "query": "port:27017"},
]

SHODAN_PRODUCT_QUERY_OVERRIDES: dict[str, str] = {
    "ollama": "port:11434",
    "open webui": 'http.title:"Open WebUI"',
    "jupyter": 'http.title:"Jupyter"',
    "n8n": 'http.title:"n8n"',
    "redis": "port:6379",
    "mongodb": "port:27017",
    "fortinet": 'http.title:"FortiGate"',
    "fortios": 'http.title:"FortiGate"',
    "palo alto": 'http.title:"GlobalProtect"',
    "pan-os": 'http.title:"GlobalProtect"',
    "ivanti": 'http.title:"Ivanti"',
    "openssh": 'product:"OpenSSH"',
    "apache tomcat": 'product:"Apache Tomcat"',
    "tomcat": 'product:"Apache Tomcat"',
    "apache": 'product:"Apache httpd"',
    "nginx": 'product:"nginx"',
    "kubernetes": "port:6443",
    "grafana": 'http.title:"Grafana"',
    "sap netweaver": 'http.title:"SAP NetWeaver"',
    "sap": 'http.title:"SAP"',
    "oracle database": "port:1521",
    "oracle": 'product:"Oracle"',
    "vmware": 'http.title:"VMware"',
    "veeam service provider console": "port:1280",
    "veeam": "port:9392",
    "big-ip": 'http.title:"BIG-IP"',
    "f5": 'http.title:"BIG-IP"',
    "zyxel": 'http.title:"Zyxel"',
    "gitlab": 'http.title:"GitLab"',
    "argo cd": 'http.title:"Argo CD"',
    "argocd": 'http.title:"Argo CD"',
    "next.js": 'http.component:"Next.js"',
    "nextjs": 'http.component:"Next.js"',
    "drupal": 'http.component:"Drupal"',
    "wordpress": 'http.component:"WordPress"',
    "liferay": 'http.title:"Liferay"',
    "citrix": 'http.title:"Citrix Gateway"',
    "netscaler": 'http.title:"NetScaler"',
    "confluence": 'http.title:"Confluence"',
    "jenkins": 'http.title:"Dashboard [Jenkins]"',
    "cisco": 'http.title:"Cisco"',
    "microsoft exchange": 'http.title:"Outlook"',
}

SHODAN_GENERIC_NAMES = {
    "unknown",
    "various",
    "multiple",
    "n/a",
    "none",
    "other",
    "general",
    "enterprise",
    "cloud",
    "saas",
    "ai",
    "llm",
    "web application",
}

DomainId = Literal[
    "domain-vuln",
    "domain-ai",
    "domain-cloud",
    "domain-grc",
    "domain-endpoint",
    "domain-threat",
]

SeverityLevel = Literal["Critical", "High", "Medium", "Info"]

DOMAIN_DEFINITIONS: dict[str, dict[str, Any]] = {
    "domain-vuln": {
        "label": "Vulnerabilities & Exploits",
        "severity": "Critical",
        "summary": (
            "Zero-days, CISA Known Exploited Vulnerabilities (KEV), high-CVSS NVD disclosures, "
            "and active weaponized exploits targeting edge appliances, hypervisors, and enterprise software."
        ),
        "affected_tech": ["Edge Firewalls", "VPN Gateways", "Enterprise Web Apps"],
        "controls": [
            {"framework": "NIST CSF 2.0", "id": "ID.RA-01", "title": "Vulnerability identification and documentation"},
            {"framework": "ISO 27001:2022", "id": "A.8.8", "title": "Management of technical vulnerabilities"},
        ],
        "source_name": "CISA KEV & NVD",
        "source_url": "https://nvd.nist.gov/",
    },
    "domain-ai": {
        "label": "AI & Agentic Security",
        "severity": "Critical",
        "summary": (
            "Threats targeting LLM applications, autonomous coding/enterprise agents, Model Context Protocol (MCP) "
            "tool servers, indirect prompt injection, RAG poisoning, and AI supply chain compromises."
        ),
        "affected_tech": ["MCP Servers", "Agentic Frameworks", "LLM Inference Gateways"],
        "controls": [
            {"framework": "OWASP LLM Top 10", "id": "LLM01:2025", "title": "Prompt Injection"},
            {"framework": "NIST AI RMF", "id": "MEASURE 2.7", "title": "AI System Security & Resilience"},
        ],
        "source_name": "OWASP GenAI & Threat Intel",
        "source_url": "https://genai.owasp.org/",
    },
    "domain-cloud": {
        "label": "Cloud & SaaS Security",
        "severity": "High",
        "summary": (
            "IAM privilege escalation paths, OAuth/SSO token abuse, Kubernetes & container escapes, "
            "CI/CD secret exfiltration, and multi-tenant SaaS misconfigurations."
        ),
        "affected_tech": ["Kubernetes", "AWS IAM", "Microsoft Entra ID", "GitHub Actions"],
        "controls": [
            {"framework": "NIST CSF 2.0", "id": "PR.AA-05", "title": "Access permissions and least privilege"},
            {"framework": "ISO 27001:2022", "id": "A.5.23", "title": "Information security for use of cloud services"},
        ],
        "source_name": "Cloud Security Advisories",
        "source_url": "https://www.bleepingcomputer.com/",
    },
    "domain-grc": {
        "label": "GRC & Regulatory Compliance",
        "severity": "Info",
        "summary": (
            "Updates to NIST Cybersecurity Framework 2.0, NIST SP 800-53, ISO/IEC 27001, "
            "EU NIS2/DORA enforcement, SEC cyber disclosure mandates, and AI governance standards."
        ),
        "affected_tech": ["Governance Policies", "Audit Controls", "Third-Party Risk"],
        "controls": [
            {"framework": "NIST CSF 2.0", "id": "GV.RM-01", "title": "Risk Management Objectives"},
            {"framework": "ISO 27001:2022", "id": "A.5.31", "title": "Legal, statutory, regulatory and contractual requirements"},
        ],
        "source_name": "NIST Cybersecurity RSS",
        "source_url": "https://www.nist.gov/cyberframework",
    },
    "domain-endpoint": {
        "label": "Endpoint & Network",
        "severity": "High",
        "summary": (
            "Kernel/EDR bypasses, BYOVD driver abuse, Windows/Linux/macOS privilege escalation, "
            "DNS/BGP hijacking, and lateral movement detections across corporate networks."
        ),
        "affected_tech": ["Windows Kernel", "Linux eBPF", "EDR Agents", "Enterprise Routers"],
        "controls": [
            {"framework": "NIST CSF 2.0", "id": "DE.CM-01", "title": "Networks and network services monitored"},
            {"framework": "ISO 27001:2022", "id": "A.8.20", "title": "Networks security"},
        ],
        "source_name": "BleepingComputer & THN",
        "source_url": "https://thehackernews.com/",
    },
    "domain-threat": {
        "label": "Threat Actors & TTPs (MITRE ATT&CK)",
        "severity": "Critical",
        "summary": (
            "Tracked APT groups, ransomware-as-a-service (RaaS) affiliates, initial access brokers, "
            "malware loaders, and emerging MITRE ATT&CK behavioral patterns."
        ),
        "affected_tech": ["Identity Providers", "Virtualization Hosts", "Remote Access Tools"],
        "controls": [
            {"framework": "NIST CSF 2.0", "id": "DE.AE-02", "title": "Adverse events analyzed to understand attack targets"},
            {"framework": "ISO 27001:2022", "id": "A.5.24", "title": "Information security incident management planning"},
        ],
        "source_name": "The Hacker News & CISA",
        "source_url": "https://attack.mitre.org/",
    },
}


# ---------------------------------------------------------------------------
# Pydantic Models for Gemini 2.5 Flash Structured Outputs
# ---------------------------------------------------------------------------

class ControlMapping(BaseModel):
    framework: str = Field(description="Standard such as NIST CSF 2.0, ISO 27001:2022, OWASP, OWASP LLM Top 10, or NIST AI RMF")
    id: str = Field(description="Control identifier, e.g. PR.PS-01, A.8.8, A06:2021, LLM01:2025")
    title: str = Field(description="Short control title")


class ClassifiedAdvisory(BaseModel):
    source_item_id: str = Field(description="Exact raw_id passed in the input item")
    is_security_relevant: bool = Field(
        default=True,
        description="False if this is a non-security OS/app bugfix, routine feature update, or unrelated tech news",
    )
    domain: DomainId = Field(description="Primary cybersecurity domain ID from the 6 core domains")
    title: str = Field(description="Concise, scannable threat intelligence node title (max 70 chars)")
    summary: str = Field(description="2-4 sentence technical threat intelligence summary")
    severity: SeverityLevel = Field(description="Risk severity level")
    cvss_score: Optional[float] = Field(default=None, description="Numeric CVSS base score (0.0-10.0) if applicable, else null")
    cvss_vector: Optional[str] = Field(default=None, description="CVSS vector string if known, else null")
    cve_ids: list[str] = Field(default_factory=list, description="List of CVE IDs referenced, e.g. CVE-2026-12345")
    cisa_kev: bool = Field(default=False, description="True if actively exploited or listed in CISA KEV")
    vendors: list[str] = Field(default_factory=list, description="Up to 2 canonical vendor or platform names for graph linking")
    affected_tech: list[str] = Field(default_factory=list, description="Specific affected products, versions, or technologies")
    mitre_ttps: list[str] = Field(default_factory=list, description="Up to 2 MITRE ATT&CK techniques, e.g. 'T1190 - Exploit Public-Facing Application'")
    controls: list[ControlMapping] = Field(default_factory=list, description="1-3 mapped NIST, ISO 27001, or OWASP controls")
    remediation: str = Field(description="Actionable mitigation and remediation guidance")
    related_keywords: list[str] = Field(default_factory=list, description="Key threat actor, campaign, or CVE tags to link related issues")


class ClassifiedAdvisoryBatch(BaseModel):
    items: list[ClassifiedAdvisory]


# ---------------------------------------------------------------------------
# Feed Ingestion Helpers
# ---------------------------------------------------------------------------

def slugify(value: str, max_len: int = 48) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    if not cleaned:
        cleaned = hashlib.sha1(value.encode("utf-8")).hexdigest()[:10]
    return cleaned[:max_len].strip("-")


def strip_html(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", text or "")).strip()


def parse_dt(value: Any) -> Optional[datetime]:
    if not value:
        return None
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        dt = date_parser.parse(str(value))
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def http_get(url: str, params: Optional[dict[str, Any]] = None, headers: Optional[dict[str, str]] = None) -> requests.Response:
    merged_headers = {"User-Agent": USER_AGENT}
    if headers:
        merged_headers.update(headers)
    resp = requests.get(url, params=params, headers=merged_headers, timeout=REQUEST_TIMEOUT)
    resp.raise_for_status()
    return resp


def fetch_cisa_kev(cutoff: datetime) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, dict[str, str]]]:
    items: list[dict[str, Any]] = []
    kev_by_cve: dict[str, dict[str, str]] = {}
    # Include a 1-day buffer on dateAdded because KEV uses YYYY-MM-DD strings without time
    date_cutoff = (cutoff - timedelta(days=1)).date()
    try:
        data = http_get(CISA_KEV_URL).json()
        for vuln in data.get("vulnerabilities", []):
            cve_id = vuln.get("cveID", "").strip().upper()
            due_date = (vuln.get("dueDate") or "").strip()
            ransomware_use = (vuln.get("knownRansomwareCampaignUse") or "Unknown").strip()
            if cve_id:
                kev_by_cve[cve_id] = {
                    "kev_due_date": due_date,
                    "ransomware_use": ransomware_use,
                }
            added_str = vuln.get("dateAdded", "")
            added_dt = parse_dt(added_str)
            if not added_dt or added_dt.date() < date_cutoff:
                continue
            vendor = vuln.get("vendorProject", "").strip()
            product = vuln.get("product", "").strip()
            items.append({
                "raw_id": f"kev-{cve_id or slugify(vuln.get('vulnerabilityName', ''))}",
                "source_name": "CISA KEV",
                "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}" if cve_id else "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                "published_at": added_dt.isoformat().replace("+00:00", "Z"),
                "title": f"{cve_id}: {vuln.get('vulnerabilityName', 'Known Exploited Vulnerability')}",
                "raw_text": (
                    f"Vendor: {vendor}. Product: {product}. "
                    f"Description: {vuln.get('shortDescription', '')}. "
                    f"Required Action: {vuln.get('requiredAction', '')}. "
                    f"Ransomware Campaign Use: {ransomware_use}. "
                    f"Due Date: {due_date or 'N/A'}."
                ),
                "cve_ids": [cve_id] if cve_id else [],
                "cisa_kev": True,
                "kev_due_date": due_date,
                "ransomware_use": ransomware_use,
                "cvss_score": None,
                "cvss_vector": None,
            })
        return items, {"name": "CISA KEV", "status": "ok", "items_fetched": len(items)}, kev_by_cve
    except Exception as exc:
        logger.warning("CISA KEV fetch failed: %s", exc)
        return [], {"name": "CISA KEV", "status": f"error: {exc}", "items_fetched": 0}, {}


def extract_nvd_cvss(metrics: dict[str, Any]) -> tuple[Optional[float], Optional[str]]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metric_list = metrics.get(key) or []
        if metric_list:
            cvss_data = metric_list[0].get("cvssData", {})
            score = cvss_data.get("baseScore")
            vector = cvss_data.get("vectorString")
            if score is not None:
                return float(score), vector
    return None, None


def _extract_poc_refs(references: list[dict[str, Any]]) -> list[str]:
    poc_urls: list[str] = []
    for ref in references:
        url = (ref.get("url") or "").strip()
        if not url.lower().startswith(("https://", "http://")):
            continue
        tags = {str(t).strip().lower() for t in (ref.get("tags") or [])}
        is_exploit_tag = "exploit" in tags
        is_poc_host = bool(re.search(r"(exploit-db\.com|packetstormsecurity|nuclei-templates|github\.com/.+/(?:cve-|poc|exploit))", url, flags=re.IGNORECASE))
        if (is_exploit_tag or is_poc_host) and url not in poc_urls:
            poc_urls.append(url)
    return poc_urls[:2]


def fetch_nvd_recent(cutoff: datetime, now: datetime, max_items: int = 24) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    items: list[dict[str, Any]] = []
    headers: dict[str, str] = {}
    nvd_key = os.getenv("NVD_API_KEY", "").strip()
    if nvd_key:
        headers["apiKey"] = nvd_key

    params = {
        "pubStartDate": cutoff.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "resultsPerPage": 60,
    }
    try:
        data = http_get(NVD_API_URL, params=params, headers=headers).json()
        candidates: list[dict[str, Any]] = []
        for entry in data.get("vulnerabilities", []):
            cve = entry.get("cve", {})
            cve_id = cve.get("id", "")
            descs = cve.get("descriptions", [])
            en_desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
            if not en_desc or en_desc.startswith("** REJECT **"):
                continue
            score, vector = extract_nvd_cvss(cve.get("metrics", {}))
            pub_dt = parse_dt(cve.get("published")) or now
            raw_refs = cve.get("references", []) or []
            refs = [r.get("url") for r in raw_refs if r.get("url")]
            poc_refs = _extract_poc_refs(raw_refs)
            candidates.append({
                "raw_id": f"nvd-{cve_id}",
                "source_name": "NVD API",
                "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}" if cve_id else (refs[0] if refs else "https://nvd.nist.gov/"),
                "published_at": pub_dt.isoformat().replace("+00:00", "Z"),
                "title": f"{cve_id}: {en_desc[:90]}",
                "raw_text": en_desc,
                "cve_ids": [cve_id] if cve_id else [],
                "cisa_kev": False,
                "has_poc": bool(poc_refs),
                "poc_refs": poc_refs,
                "cvss_score": score,
                "cvss_vector": vector,
            })

        # Prioritize highest CVSS vulnerabilities so daily graph emphasizes impactful CVEs
        candidates.sort(key=lambda x: (x["cvss_score"] is not None, x["cvss_score"] or 0.0), reverse=True)
        items = candidates[:max_items]
        return items, {"name": "NVD API", "status": "ok", "items_fetched": len(items)}
    except Exception as exc:
        logger.warning("NVD API fetch failed: %s", exc)
        return [], {"name": "NVD API", "status": f"error: {exc}", "items_fetched": 0}


def fetch_rss_feed(url: str, source_name: str, cutoff: datetime, max_items: int = 8) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    items: list[dict[str, Any]] = []
    try:
        resp = http_get(url)
        parsed = feedparser.parse(resp.content)
        for entry in parsed.entries:
            pub_raw = entry.get("published") or entry.get("updated")
            pub_dt = parse_dt(pub_raw)
            if not pub_dt and entry.get("published_parsed"):
                pub_dt = datetime(*entry.published_parsed[:6], tzinfo=timezone.utc)
            if not pub_dt or pub_dt < cutoff:
                continue

            title = strip_html(entry.get("title", ""))
            link = (entry.get("link") or "").strip()
            desc = strip_html(entry.get("summary") or entry.get("description") or "")
            cve_matches = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", f"{title} {desc}", flags=re.IGNORECASE)))
            cve_matches = [c.upper() for c in cve_matches]

            # Filter out routine non-security OS/software bug-fix articles (e.g. Windows Update stability posts)
            if "/news/microsoft/" in link.lower() or "/news/software/" in link.lower():
                sec_signal = re.search(
                    r"\b(cve-\d{4}|vulnerab|exploit|zero-day|0-day|ransomware|malware|breach|phish|backdoor|rce|security)\b",
                    f"{title} {desc}",
                    flags=re.IGNORECASE,
                )
                if not sec_signal:
                    continue

            has_poc = bool(
                re.search(
                    r"\b(poc released|proof-of-concept|public exploit|exploit code|metasploit module|nuclei template)\b",
                    f"{title} {desc}",
                    flags=re.IGNORECASE,
                )
            )
            items.append({
                "raw_id": f"rss-{slugify(source_name)}-{hashlib.sha1((link or title).encode('utf-8')).hexdigest()[:10]}",
                "source_name": source_name,
                "source_url": link or url,
                "published_at": pub_dt.isoformat().replace("+00:00", "Z"),
                "title": title,
                "raw_text": desc[:1400],
                "cve_ids": cve_matches,
                "cisa_kev": False,
                "has_poc": has_poc,
                "poc_refs": [],
                "cvss_score": None,
                "cvss_vector": None,
            })
            if len(items) >= max_items:
                break

        return items, {"name": source_name, "status": "ok", "items_fetched": len(items)}
    except Exception as exc:
        logger.warning("%s RSS fetch failed: %s", source_name, exc)
        return [], {"name": source_name, "status": f"error: {exc}", "items_fetched": 0}


# ---------------------------------------------------------------------------
# Gemini Structured Classification & Graph Linking
# ---------------------------------------------------------------------------

SYSTEM_INSTRUCTION = """You are a senior Cybersecurity Threat Intelligence & GRC Analyst.
Categorize each incoming advisory into EXACTLY ONE of the 6 core domains:
1. "domain-vuln" -> Vulnerabilities & Exploits (CVEs, zero-days, KEVs, RCE/auth bypass bugs)
2. "domain-ai" -> AI & Agentic Security (LLMs, MCP servers, prompt injection, RAG poisoning, AI supply chain)
3. "domain-cloud" -> Cloud & SaaS Security (AWS/Azure/GCP, IAM/OAuth/Entra, Kubernetes, containers, CI/CD, SaaS)
4. "domain-grc" -> GRC & Regulatory Compliance (NIST frameworks, ISO 27001, NIS2, DORA, SEC, policy & compliance)
5. "domain-endpoint" -> Endpoint & Network (Windows/Linux/macOS, kernel/BYOVD, EDR, routers, BGP/DNS, firewalls)
6. "domain-threat" -> Threat Actors & TTPs (MITRE ATT&CK) (APT groups, ransomware campaigns, loaders, threat actor TTPs)

For every item:
- Set is_security_relevant=false for non-security OS bug fixes, driver stability patches, or unrelated tech/gaming news.
- Produce a crisp, informative title and 2-4 sentence summary.
- Assign severity: Critical (CVSS >= 9.0, KEV, active zero-day, or major ransomware), High (CVSS 7.0-8.9 or serious enterprise risk), Medium (CVSS 4.0-6.9), or Info (governance/policy/guidance).
- Preserve provided cvss_score, cvss_vector, cve_ids, and cisa_kev flags accurately.
- Extract up to 2 canonical vendor/platform names, up to 2 MITRE ATT&CK techniques (e.g. 'T1190 - Exploit Public-Facing Application'), and 1-3 mapped NIST CSF 2.0 / ISO 27001:2022 / OWASP controls.
- Return items using the exact source_item_id provided."""


DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
FALLBACK_GEMINI_MODELS = (
    "gemini-3.5-flash-lite",
    "gemini-3.5-flash",
    "gemini-3-flash",
    "gemini-3-flash-preview",
    "gemini-2.5-flash-lite",
    "gemini-2.5-flash",
)


def _generate_batch_with_retry(
    client: genai.Client,
    contents: str,
    model_candidates: list[str],
    max_retries_per_model: int = 5,
) -> Any:
    primary_error: Optional[Exception] = None
    last_error: Optional[Exception] = None
    for idx, candidate in enumerate(model_candidates):
        for attempt in range(1, max_retries_per_model + 1):
            try:
                return client.models.generate_content(
                    model=candidate,
                    contents=contents,
                    config=types.GenerateContentConfig(
                        system_instruction=SYSTEM_INSTRUCTION,
                        response_mime_type="application/json",
                        response_schema=ClassifiedAdvisoryBatch,
                        temperature=0.1,
                    ),
                )
            except (genai_errors.ServerError, genai_errors.ClientError) as exc:
                last_error = exc
                if idx == 0:
                    primary_error = exc
                code = getattr(exc, "code", None)
                if code == 404:
                    logger.warning("Model %s returned 404 NOT_FOUND; trying next fallback model.", candidate)
                    break
                if code in (429, 500, 502, 503, 504) or isinstance(exc, genai_errors.ServerError):
                    if attempt < max_retries_per_model:
                        delay = min(45.0, (2 ** attempt) * 2.5) + random.uniform(0.5, 2.0)
                        logger.warning(
                            "Transient API error (%s) on %s (attempt %d/%d); retrying in %.1fs...",
                            code or type(exc).__name__,
                            candidate,
                            attempt,
                            max_retries_per_model,
                            delay,
                        )
                        time.sleep(delay)
                        continue
                    logger.warning("Model %s failed after %d attempts (%s); trying fallback if available.", candidate, max_retries_per_model, exc)
                    break
                raise
    if primary_error and getattr(last_error, "code", None) == 404:
        raise primary_error
    if last_error:
        raise last_error
    raise RuntimeError("No Gemini model candidates available.")


def classify_with_gemini(
    raw_items: list[dict[str, Any]],
    api_key: str,
    model_name: str = DEFAULT_GEMINI_MODEL,
    batch_size: int = 15,
) -> list[ClassifiedAdvisory]:
    if not raw_items:
        return []

    client = genai.Client(api_key=api_key)
    classified: list[ClassifiedAdvisory] = []
    first_error: Optional[Exception] = None
    model_candidates = list(dict.fromkeys([model_name, *FALLBACK_GEMINI_MODELS]))

    for idx in range(0, len(raw_items), batch_size):
        if idx > 0:
            time.sleep(2.0)
        batch = raw_items[idx : idx + batch_size]
        prompt_payload = [
            {
                "source_item_id": item["raw_id"],
                "source_name": item["source_name"],
                "published_at": item["published_at"],
                "title": item["title"],
                "description": item["raw_text"],
                "known_cves": item["cve_ids"],
                "cisa_kev": item["cisa_kev"],
                "cvss_score": item["cvss_score"],
                "cvss_vector": item["cvss_vector"],
            }
            for item in batch
        ]

        logger.info("Classifying batch of %d items via %s...", len(batch), model_candidates[0])
        try:
            response = _generate_batch_with_retry(
                client=client,
                contents=(
                    "Analyze and classify the following cybersecurity advisories into the structured schema:\n"
                    + json.dumps(prompt_payload, indent=2)
                ),
                model_candidates=model_candidates,
            )
        except Exception as exc:
            if first_error is None:
                first_error = exc
            logger.warning(
                "Batch starting at index %d failed (%s); continuing with %d classified items so far.",
                idx,
                exc,
                len(classified),
            )
            continue

        parsed_batch: Optional[ClassifiedAdvisoryBatch] = getattr(response, "parsed", None)
        if parsed_batch is None and response.text:
            parsed_batch = ClassifiedAdvisoryBatch.model_validate_json(response.text)

        if parsed_batch and parsed_batch.items:
            classified.extend(parsed_batch.items)

    if not classified and first_error is not None:
        raise first_error

    return classified


# ---------------------------------------------------------------------------
# Graph Merge, Entity Linking, and 30-Day Archive Pruning
# ---------------------------------------------------------------------------

def ensure_core_skeleton(nodes_by_id: dict[str, dict[str, Any]], edges_by_key: dict[tuple[str, str, str], dict[str, Any]], now_iso: str) -> None:
    today_str = now_iso[:10]
    if "root" not in nodes_by_id:
        nodes_by_id["root"] = {
            "id": "root",
            "label": "Cybersecurity Landscape",
            "node_type": "root",
            "domain": "root",
            "domain_label": "Cybersecurity Landscape",
            "severity": "Info",
            "date": today_str,
            "published_at": now_iso,
            "summary": (
                "Central command-center taxonomy aggregating daily threat intelligence, actively exploited "
                "vulnerabilities, AI/agentic security risks, cloud posture advisories, regulatory updates, "
                "endpoint telemetry, and MITRE ATT&CK adversary TTPs across a rolling 30-day archive."
            ),
            "cvss_score": None,
            "cvss_vector": None,
            "cve_ids": [],
            "cisa_kev": False,
            "affected_tech": ["Enterprise Hybrid Infrastructure", "AI & Agentic Pipelines", "Cloud & SaaS"],
            "controls": [
                {"framework": "NIST CSF 2.0", "id": "GV.OC-01", "title": "Organizational Context & Risk Strategy"},
                {"framework": "ISO 27001:2022", "id": "A.5.7", "title": "Threat intelligence"},
            ],
            "mitre_ttps": [],
            "remediation": "Monitor daily prioritized Critical/High advisories and enforce CISA KEV remediation SLAs.",
            "source_name": "CyberFeed Aggregator",
            "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        }
    else:
        nodes_by_id["root"]["date"] = today_str
        nodes_by_id["root"]["published_at"] = now_iso

    for dom_id, cfg in DOMAIN_DEFINITIONS.items():
        if dom_id not in nodes_by_id:
            nodes_by_id[dom_id] = {
                "id": dom_id,
                "label": cfg["label"],
                "node_type": "domain",
                "domain": dom_id,
                "domain_label": cfg["label"],
                "severity": cfg["severity"],
                "date": today_str,
                "published_at": now_iso,
                "summary": cfg["summary"],
                "cvss_score": None,
                "cvss_vector": None,
                "cve_ids": [],
                "cisa_kev": False,
                "affected_tech": cfg["affected_tech"],
                "controls": cfg["controls"],
                "mitre_ttps": [],
                "remediation": "Expand this domain branch to inspect daily issues, affected vendors, and mapped controls.",
                "source_name": cfg["source_name"],
                "source_url": cfg["source_url"],
            }
        else:
            nodes_by_id[dom_id]["date"] = today_str
            nodes_by_id[dom_id]["published_at"] = now_iso

        edge_key = ("root", dom_id, "has_domain")
        edges_by_key.setdefault(
            edge_key,
            {
                "id": f"e-root-{dom_id}",
                "source": "root",
                "target": dom_id,
                "relation": "has_domain",
                "label": "domain",
            },
        )

    SUITE_TOOLS: list[dict[str, Any]] = [
        {
            "id": "tool-scopeguard",
            "label": "ScopeGuard by CyberFeed (MCP Auditor)",
            "domain": "domain-ai",
            "summary": (
                "Zero-Trust AI Agent & MCP Permission Auditor by CyberFeed (100% client-side, connect-src none CSP). "
                "Parses mcp.json, Claude/Cursor/Antigravity/Zed configs, agent YAML manifests, and OpenAPI specs to "
                "compute a 0-100 risk score, map toxic tool combinations, and generate hardened configs + GRC reviews."
            ),
            "affected_tech": ["mcp.json Configurations", "AI Agent Manifests", "OpenAPI 3.x Tool Specs"],
            "controls": [
                {"framework": "OWASP Agentic Top 10 (2026)", "id": "ASI01-ASI09", "title": "Toxic tool chains, privilege abuse, supply chain & HITL"},
                {"framework": "OWASP LLM Top 10 (2026)", "id": "LLM01 / LLM07", "title": "Prompt Injection & Insecure Tool Design"},
                {"framework": "MCP Security Best Practices", "id": "MCP-2026", "title": "Least-privilege mounts, OAuth 2.1 PKCE & pinned packages"},
            ],
            "mitre_ttps": ["AML.T0051 - LLM Prompt Injection"],
            "remediation": "Paste or upload mcp.json or AI agent manifests into ScopeGuard to detect toxic tool chains and apply Hardened Configs.",
            "source_name": "CyberFeed Suite • ScopeGuard",
            "source_url": "https://ihackpy.github.io/ScopeGuard/",
            "edge_id": "e-ai-tool-scopeguard",
        },
        {
            "id": "tool-crxvet",
            "label": "CyberFeed CRXVet (Extension Auditor)",
            "domain": "domain-endpoint",
            "summary": (
                "100% client-side, zero-paid-API Browser Extension Security & Privacy Auditor by CyberFeed. "
                "Unpacks CRX2/CRX3 & ZIP packages in browser memory without executing code, scores dangerous permissions, "
                "maps bundled JS library CVEs via OSV.dev, and flags privacy policy contradictions."
            ),
            "affected_tech": ["Chrome / Edge / Chromium Extensions", "CRX2 & CRX3 Packages", "manifest.json (MV2 / MV3)"],
            "controls": [
                {"framework": "NIST CSF 2.0", "id": "ID.AM-02", "title": "Software, services & browser extension inventory"},
                {"framework": "ISO 27001:2022", "id": "A.8.19", "title": "Installation of software on operational systems"},
                {"framework": "OWASP", "id": "A06:2021", "title": "Vulnerable and Outdated Components (OSV.dev)"},
            ],
            "mitre_ttps": ["T1176 - Browser Extensions"],
            "remediation": "Inspect .crx/.zip packages or Web Store IDs in CyberFeed CRXVet before approving extensions on corporate endpoints.",
            "source_name": "CyberFeed Suite • CRXVet",
            "source_url": "https://ihackpy.github.io/CyberFeedCRXVet/",
            "edge_id": "e-endpoint-tool-crxvet",
        },
    ]

    for tool in SUITE_TOOLS:
        tid = tool["id"]
        dom_id = tool["domain"]
        if tid not in nodes_by_id:
            nodes_by_id[tid] = {
                "id": tid,
                "label": tool["label"],
                "node_type": "tool",
                "domain": dom_id,
                "domain_label": DOMAIN_DEFINITIONS[dom_id]["label"],
                "severity": "Info",
                "date": today_str,
                "published_at": now_iso,
                "summary": tool["summary"],
                "cvss_score": None,
                "cvss_vector": None,
                "cve_ids": [],
                "cisa_kev": False,
                "affected_tech": tool["affected_tech"],
                "controls": tool["controls"],
                "mitre_ttps": tool["mitre_ttps"],
                "remediation": tool["remediation"],
                "source_name": tool["source_name"],
                "source_url": tool["source_url"],
            }
        else:
            nodes_by_id[tid]["date"] = today_str
            nodes_by_id[tid]["published_at"] = now_iso

        edges_by_key.setdefault(
            (dom_id, tid, "provides_tool"),
            {
                "id": tool["edge_id"],
                "source": dom_id,
                "target": tid,
                "relation": "provides_tool",
                "label": "defense tool",
            },
        )


def add_edge(edges_by_key: dict[tuple[str, str, str], dict[str, Any]], source: str, target: str, relation: str, label: str) -> None:
    if source == target:
        return
    key = (source, target, relation)
    if key not in edges_by_key:
        eid = f"e-{slugify(source, 20)}-{slugify(target, 20)}-{slugify(relation, 12)}"
        edges_by_key[key] = {
            "id": eid,
            "source": source,
            "target": target,
            "relation": relation,
            "label": label,
        }


def load_existing_data(path: Path) -> dict[str, Any]:
    if path.exists():
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    return {"meta": {}, "nodes": [], "edges": []}


def _attach_corroborating_source(node: dict[str, Any], item: dict[str, Any]) -> None:
    """Enrich an existing issue node with corroborating coverage, KEV flag, PoC, and CVSS."""
    if item.get("cisa_kev"):
        node["cisa_kev"] = True
        node["severity"] = "Critical"
    if item.get("kev_due_date") and not node.get("kev_due_date"):
        node["kev_due_date"] = item["kev_due_date"]
    if item.get("ransomware_use") and item.get("ransomware_use") != "Unknown":
        node["ransomware_use"] = item["ransomware_use"]
    if item.get("has_poc"):
        node["has_poc"] = True
        existing_pocs = list(node.get("poc_refs") or [])
        for u in item.get("poc_refs") or []:
            if u not in existing_pocs:
                existing_pocs.append(u)
        if existing_pocs:
            node["poc_refs"] = existing_pocs[:2]
    if item.get("cvss_score") is not None:
        existing_cvss = node.get("cvss_score")
        if existing_cvss is None or float(item["cvss_score"]) > float(existing_cvss):
            node["cvss_score"] = float(item["cvss_score"])
            if item.get("cvss_vector"):
                node["cvss_vector"] = item["cvss_vector"]

    src_url = (item.get("source_url") or "").strip()
    if not src_url or src_url.lower() == (node.get("source_url") or "").strip().lower():
        return
    extra = node.setdefault("additional_sources", [])
    seen_urls = {s.get("url", "").strip().lower() for s in extra if isinstance(s, dict)}
    if src_url.lower() not in seen_urls:
        extra.append({
            "name": item.get("source_name", "Reference"),
            "url": src_url,
            "title": item.get("title", ""),
        })


def deduplicate_raw_items(raw_items: list[dict[str, Any]], nodes_by_id: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    existing_urls: set[str] = set()
    existing_titles: set[str] = set()
    existing_cves: dict[str, dict[str, Any]] = {}

    for node in nodes_by_id.values():
        if node.get("node_type") != "issue":
            continue
        if node.get("source_url"):
            existing_urls.add(node["source_url"].strip().lower())
        for extra in node.get("additional_sources", []):
            if isinstance(extra, dict) and extra.get("url"):
                existing_urls.add(extra["url"].strip().lower())
        if node.get("label"):
            existing_titles.add(slugify(node["label"], 80))
        for cve in node.get("cve_ids", []):
            existing_cves.setdefault(cve.upper(), node)

    unique_items: list[dict[str, Any]] = []
    seen_batch_by_sig: dict[str, dict[str, Any]] = {}

    for item in raw_items:
        url_key = item["source_url"].strip().lower()
        title_key = slugify(item["title"], 80)
        cves = [c.upper() for c in item.get("cve_ids", [])]

        if url_key in existing_urls or title_key in existing_titles:
            continue

        # Merge single-CVE coverage across CISA KEV, NVD, and RSS feeds into existing node
        if len(cves) == 1 and cves[0] in existing_cves:
            _attach_corroborating_source(existing_cves[cves[0]], item)
            continue

        # Upgrade multi-CVE existing nodes if CISA KEV confirms exploitation
        if item.get("cisa_kev") and cves:
            matched_existing = False
            for cve in cves:
                if cve in existing_cves:
                    _attach_corroborating_source(existing_cves[cve], item)
                    matched_existing = True
            if matched_existing:
                continue

        batch_sig = cves[0] if len(cves) == 1 else url_key
        if batch_sig in seen_batch_by_sig:
            _attach_corroborating_source(seen_batch_by_sig[batch_sig], item)
            continue

        seen_batch_by_sig[batch_sig] = item
        unique_items.append(item)

    return unique_items


def merge_and_prune(
    existing_data: dict[str, Any],
    raw_by_id: dict[str, dict[str, Any]],
    classified_items: list[ClassifiedAdvisory],
    source_stats: list[dict[str, Any]],
    archive_days: int,
    now: datetime,
) -> dict[str, Any]:
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    nodes_by_id: dict[str, dict[str, Any]] = {n["id"]: n for n in existing_data.get("nodes", []) if "id" in n}
    edges_by_key: dict[tuple[str, str, str], dict[str, Any]] = {
        (e["source"], e["target"], e["relation"]): e
        for e in existing_data.get("edges", [])
        if "source" in e and "target" in e and "relation" in e
    }

    ensure_core_skeleton(nodes_by_id, edges_by_key, now_iso)

    for item in classified_items:
        if not getattr(item, "is_security_relevant", True):
            logger.info("Skipping non-security item: %s", item.title)
            continue
        raw = raw_by_id.get(item.source_item_id)
        if not raw:
            continue

        domain_id = item.domain if item.domain in DOMAIN_DEFINITIONS else "domain-vuln"
        domain_label = DOMAIN_DEFINITIONS[domain_id]["label"]
        pub_at = raw["published_at"]
        date_str = pub_at[:10]

        cves = sorted(set([c.upper() for c in (item.cve_ids or raw.get("cve_ids") or [])]))
        cvss_score = item.cvss_score if item.cvss_score is not None else raw.get("cvss_score")
        cvss_vector = item.cvss_vector or raw.get("cvss_vector")
        is_kev = bool(item.cisa_kev or raw.get("cisa_kev"))

        issue_slug = slugify(cves[0] if cves else item.title, 42)
        issue_id = f"issue-{issue_slug}"
        if issue_id in nodes_by_id:
            issue_id = f"issue-{issue_slug}-{hashlib.sha1(raw['source_url'].encode('utf-8')).hexdigest()[:6]}"

        controls_dicts = [c.model_dump() for c in item.controls]

        node_obj: dict[str, Any] = {
            "id": issue_id,
            "label": item.title,
            "node_type": "issue",
            "domain": domain_id,
            "domain_label": domain_label,
            "severity": "Critical" if is_kev else item.severity,
            "date": date_str,
            "published_at": pub_at,
            "summary": item.summary,
            "cvss_score": cvss_score,
            "cvss_vector": cvss_vector,
            "cve_ids": cves,
            "cisa_kev": is_kev,
            "affected_tech": item.affected_tech[:6],
            "controls": controls_dicts,
            "mitre_ttps": item.mitre_ttps[:4],
            "remediation": item.remediation,
            "source_name": raw["source_name"],
            "source_url": raw["source_url"],
            "_keywords": item.related_keywords,
        }
        if raw.get("kev_due_date"):
            node_obj["kev_due_date"] = raw["kev_due_date"]
        if raw.get("ransomware_use"):
            node_obj["ransomware_use"] = raw["ransomware_use"]
        if raw.get("has_poc"):
            node_obj["has_poc"] = True
        if raw.get("poc_refs"):
            node_obj["poc_refs"] = raw["poc_refs"][:2]
        if raw.get("additional_sources"):
            node_obj["additional_sources"] = raw["additional_sources"]
        nodes_by_id[issue_id] = node_obj
        add_edge(edges_by_key, domain_id, issue_id, "reports_issue", "advisory")

        # Link canonical Vendor nodes
        for vendor in item.vendors[:2]:
            vendor_id = f"vendor-{slugify(vendor, 32)}"
            if vendor_id not in nodes_by_id:
                nodes_by_id[vendor_id] = {
                    "id": vendor_id,
                    "label": f"Vendor: {vendor}",
                    "node_type": "vendor",
                    "domain": domain_id,
                    "domain_label": domain_label,
                    "severity": item.severity,
                    "date": date_str,
                    "published_at": pub_at,
                    "summary": f"Affected technology vendor/platform referenced in daily intelligence ({vendor}).",
                    "cvss_score": cvss_score,
                    "cvss_vector": None,
                    "cve_ids": cves,
                    "cisa_kev": is_kev,
                    "affected_tech": item.affected_tech[:4],
                    "controls": controls_dicts[:2],
                    "mitre_ttps": item.mitre_ttps[:2],
                    "remediation": item.remediation,
                    "source_name": raw["source_name"],
                    "source_url": raw["source_url"],
                }
            add_edge(edges_by_key, issue_id, vendor_id, "affects_vendor", "affects")

        # Link canonical MITRE ATT&CK TTP nodes
        for ttp in item.mitre_ttps[:2]:
            ttp_code_match = re.match(r"((?:AML\.)?T\d{4}(?:\.\d{3})?)", ttp.strip(), flags=re.IGNORECASE)
            ttp_slug = slugify(ttp_code_match.group(1) if ttp_code_match else ttp, 30)
            ttp_id = f"ttp-{ttp_slug}"
            if ttp_id not in nodes_by_id:
                attack_url = (
                    f"https://attack.mitre.org/techniques/{ttp_code_match.group(1).replace('.', '/').upper()}/"
                    if ttp_code_match and not ttp_code_match.group(1).upper().startswith("AML.")
                    else "https://attack.mitre.org/"
                )
                nodes_by_id[ttp_id] = {
                    "id": ttp_id,
                    "label": f"MITRE {ttp[:36]}",
                    "node_type": "ttp",
                    "domain": "domain-threat",
                    "domain_label": DOMAIN_DEFINITIONS["domain-threat"]["label"],
                    "severity": item.severity,
                    "date": date_str,
                    "published_at": pub_at,
                    "summary": f"Adversary technique observed in active threats: {ttp}.",
                    "cvss_score": None,
                    "cvss_vector": None,
                    "cve_ids": cves,
                    "cisa_kev": is_kev,
                    "affected_tech": item.affected_tech[:3],
                    "controls": controls_dicts[:2],
                    "mitre_ttps": [ttp],
                    "remediation": item.remediation,
                    "source_name": "MITRE ATT&CK",
                    "source_url": attack_url,
                }
            add_edge(edges_by_key, issue_id, ttp_id, "uses_ttp", "uses TTP")

        # Link canonical GRC Control nodes (primary control)
        for ctrl in controls_dicts[:1]:
            ctrl_label = f"{ctrl['framework']} {ctrl['id']}".strip()
            ctrl_id = f"ctrl-{slugify(ctrl_label, 32)}"
            if ctrl_id not in nodes_by_id:
                nodes_by_id[ctrl_id] = {
                    "id": ctrl_id,
                    "label": f"Control: {ctrl['id']}",
                    "node_type": "control",
                    "domain": "domain-grc",
                    "domain_label": DOMAIN_DEFINITIONS["domain-grc"]["label"],
                    "severity": "Info",
                    "date": date_str,
                    "published_at": pub_at,
                    "summary": f"Mapped security control {ctrl_label}: {ctrl.get('title', '')}.",
                    "cvss_score": None,
                    "cvss_vector": None,
                    "cve_ids": cves,
                    "cisa_kev": False,
                    "affected_tech": [],
                    "controls": [ctrl],
                    "mitre_ttps": [],
                    "remediation": item.remediation,
                    "source_name": ctrl["framework"],
                    "source_url": "https://www.nist.gov/cyberframework",
                }
            add_edge(edges_by_key, issue_id, ctrl_id, "mitigated_by", "mitigated by")

    # Cross-link related issues sharing CVEs
    issue_nodes = [n for n in nodes_by_id.values() if n.get("node_type") == "issue"]
    for i, node_a in enumerate(issue_nodes):
        cves_a = set(node_a.get("cve_ids", []))
        if not cves_a:
            continue
        for node_b in issue_nodes[i + 1 :]:
            cves_b = set(node_b.get("cve_ids", []))
            if cves_a & cves_b:
                add_edge(edges_by_key, node_a["id"], node_b["id"], "related_to", "shared CVE")

    # Rolling 30-day archive pruning
    archive_cutoff = now - timedelta(days=archive_days)
    surviving_issues: set[str] = set()
    surviving_ids: set[str] = {"root", *DOMAIN_DEFINITIONS.keys(), "tool-scopeguard", "tool-crxvet"}

    for node_id, node in list(nodes_by_id.items()):
        node.pop("_keywords", None)
        if node.get("node_type") == "issue":
            dt = parse_dt(node.get("published_at") or node.get("date"))
            if dt and dt >= archive_cutoff:
                surviving_issues.add(node_id)
                surviving_ids.add(node_id)
                text_blob = f"{node.get('label', '')} {node.get('summary', '')} {' '.join(node.get('affected_tech', []))}"
                if node.get("domain") == "domain-ai" and re.search(
                    r"\b(mcp|agent|agentic|prompt injection|tool|plugin|api|rag|llm)\b", text_blob, flags=re.IGNORECASE
                ):
                    add_edge(edges_by_key, node_id, "tool-scopeguard", "mitigated_by", "audit via ScopeGuard")
                if node.get("domain") in ("domain-endpoint", "domain-vuln") and re.search(
                    r"\b(browser|extension|chrome|firefox|edge|crx|cookie|webview)\b", text_blob, flags=re.IGNORECASE
                ):
                    add_edge(edges_by_key, node_id, "tool-crxvet", "mitigated_by", "audit via CRXVet")

    # Keep entity nodes only if referenced by at least one surviving issue
    for (src, tgt, rel) in list(edges_by_key.keys()):
        if src in surviving_issues and tgt in nodes_by_id:
            if nodes_by_id[tgt].get("node_type") in ("vendor", "ttp", "control"):
                surviving_ids.add(tgt)

    final_nodes = [n for nid, n in nodes_by_id.items() if nid in surviving_ids]
    final_edges = [
        e
        for (src, tgt, _), e in edges_by_key.items()
        if src in surviving_ids and tgt in surviving_ids
    ]

    available_dates = sorted(
        {n["date"] for n in final_nodes if n.get("node_type") == "issue" and n.get("date")},
        reverse=True,
    )

    meta_obj: dict[str, Any] = {
        "title": "CyberFeed — Daily Threat Intelligence Brain Map",
        "generated_at": now_iso,
        "archive_window_days": archive_days,
        "sources": source_stats,
        "available_dates": available_dates,
    }
    if existing_data.get("meta", {}).get("shodan_snapshot"):
        meta_obj["shodan_snapshot"] = existing_data["meta"]["shodan_snapshot"]

    return {
        "meta": meta_obj,
        "nodes": final_nodes,
        "edges": final_edges,
    }


def _shodan_query_for_term(raw_term: str) -> Optional[str]:
    clean = re.sub(r"^(Vendor|Tech):\s*", "", (raw_term or "").strip(), flags=re.IGNORECASE)
    if not clean or len(clean) < 3 or len(clean) > 48:
        return None
    lower = clean.lower()
    if lower in SHODAN_GENERIC_NAMES:
        return None
    for key, override_q in SHODAN_PRODUCT_QUERY_OVERRIDES.items():
        if key in lower:
            return override_q
    safe_term = re.sub(r'["\\\r\n]', " ", clean).strip()
    if not safe_term:
        return None
    return f'product:"{safe_term}"'


def _fetch_shodan_count(
    query: str,
    api_key: str,
    now_iso: str,
    facets: str = "country:5,port:5,org:5",
) -> tuple[Optional[dict[str, Any]], bool]:
    """Query Shodan /shodan/host/count (0 query credits). Returns (result_dict, fatal_auth_error)."""
    try:
        resp = http_get(
            SHODAN_COUNT_URL,
            params={"key": api_key, "query": query, "facets": facets},
        )
        data = resp.json()
    except requests.HTTPError as exc:
        status_code = exc.response.status_code if exc.response is not None else 0
        if status_code in (401, 403):
            logger.warning("Shodan auth/permission error (%s); skipping remaining Shodan enrichment.", status_code)
            return None, True
        logger.warning("Shodan count HTTP %s for query %s: %s", status_code, query, exc)
        return None, False
    except Exception as exc:
        logger.warning("Shodan count failed for query %s: %s", query, exc)
        return None, False

    raw_facets = data.get("facets") or {}

    def _top_buckets(name: str, limit: int = 5) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for entry in (raw_facets.get(name) or [])[:limit]:
            val = entry.get("value")
            cnt = entry.get("count")
            if val is not None and cnt is not None:
                out.append({"name": str(val), "count": int(cnt)})
        return out

    return (
        {
            "total": int(data.get("total") or 0),
            "query": query,
            "countries": _top_buckets("country"),
            "ports": _top_buckets("port"),
            "orgs": _top_buckets("org"),
            "updated_at": now_iso,
        },
        False,
    )


def _is_fresh_timestamp(ts_str: Optional[str], now: datetime, max_age_hours: int = 20) -> bool:
    dt = parse_dt(ts_str)
    if not dt:
        return False
    return (now - dt) < timedelta(hours=max_age_hours)


def enrich_shodan_exposure(
    graph_data: dict[str, Any],
    api_key: str,
    now: datetime,
    max_queries: int = 24,
) -> None:
    """Enrich watched ports, vendors, and issues with aggregate Shodan exposure counts (0 query credits)."""
    if not api_key:
        logger.info("SHODAN_API_KEY not set; skipping Shodan exposure enrichment.")
        return

    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    nodes = graph_data.get("nodes", [])
    edges = graph_data.get("edges", [])
    nodes_by_id = {n["id"]: n for n in nodes if "id" in n}
    query_cache: dict[str, dict[str, Any]] = {}
    queries_used = 0

    def run_cached(query: str) -> tuple[Optional[dict[str, Any]], bool]:
        nonlocal queries_used
        if query in query_cache:
            return query_cache[query], False
        if queries_used >= max_queries:
            return None, False
        if queries_used > 0:
            time.sleep(1.05)
        result, auth_err = _fetch_shodan_count(query, api_key, now_iso)
        queries_used += 1
        if auth_err:
            return None, True
        if result is not None:
            query_cache[query] = result
        return result, False

    # 1. Refresh daily watched ports snapshot in meta.shodan_snapshot
    existing_snapshot = graph_data.get("meta", {}).get("shodan_snapshot") or {}
    if not _is_fresh_timestamp(existing_snapshot.get("updated_at"), now):
        port_entries: list[dict[str, Any]] = []
        for entry in SHODAN_WATCHED_PORTS:
            res, auth_err = run_cached(entry["query"])
            if auth_err:
                return
            if res is not None:
                port_entries.append(
                    {
                        "port": entry["port"],
                        "label": entry["label"],
                        "query": entry["query"],
                        "total": res["total"],
                        "countries": res["countries"],
                        "orgs": res["orgs"],
                        "updated_at": now_iso,
                    }
                )
        if port_entries:
            graph_data["meta"]["shodan_snapshot"] = {
                "updated_at": now_iso,
                "ports": port_entries,
            }

    # 2. Enrich Vendor nodes with aggregate internet exposure
    for node in nodes:
        if node.get("node_type") != "vendor":
            continue
        existing_exp = node.get("shodan_exposure") or {}
        if _is_fresh_timestamp(existing_exp.get("updated_at"), now):
            continue
        query = _shodan_query_for_term(node.get("label", ""))
        if not query:
            continue
        res, auth_err = run_cached(query)
        if auth_err:
            return
        if res is not None and res.get("total", 0) > 0:
            node["shodan_exposure"] = res

    # 3. Map linked Vendor exposure onto Issue nodes (or fallback to primary affected_tech)
    issue_to_vendors: dict[str, list[str]] = {}
    for edge in edges:
        if edge.get("relation") == "affects_vendor":
            issue_to_vendors.setdefault(edge["source"], []).append(edge["target"])

    for node in nodes:
        if node.get("node_type") != "issue":
            continue
        existing_exp = node.get("shodan_exposure") or {}
        if _is_fresh_timestamp(existing_exp.get("updated_at"), now):
            continue

        linked_vendors = issue_to_vendors.get(node["id"], [])
        inherited: Optional[dict[str, Any]] = None
        for vid in linked_vendors:
            v_node = nodes_by_id.get(vid)
            v_exp = (v_node or {}).get("shodan_exposure")
            if v_exp and v_exp.get("total", 0) > 0:
                inherited = v_exp
                break

        if inherited:
            node["shodan_exposure"] = inherited
            continue

        tech_list = node.get("affected_tech") or []
        if tech_list:
            query = _shodan_query_for_term(tech_list[0])
            if query:
                res, auth_err = run_cached(query)
                if auth_err:
                    return
                if res is not None and res.get("total", 0) > 0:
                    node["shodan_exposure"] = res

    logger.info("Shodan enrichment complete (%d /shodan/host/count calls, 0 query credits consumed).", queries_used)


def enrich_kev_catalog_metadata(graph_data: dict[str, Any], kev_by_cve: dict[str, dict[str, str]]) -> int:
    """Sync CISA KEV flags, due dates, and ransomware usage across all matching issue nodes."""
    if not kev_by_cve:
        return 0
    updated = 0
    for node in graph_data.get("nodes", []):
        if node.get("node_type") != "issue":
            continue
        for cve in node.get("cve_ids") or []:
            info = kev_by_cve.get(cve.upper())
            if not info:
                continue
            node["cisa_kev"] = True
            node["severity"] = "Critical"
            if info.get("kev_due_date"):
                node["kev_due_date"] = info["kev_due_date"]
            if info.get("ransomware_use"):
                node["ransomware_use"] = info["ransomware_use"]
            updated += 1
            break
    logger.info("KEV catalog metadata sync complete (%d matching KEV issue nodes).", updated)
    return updated


def enrich_epss_scores(graph_data: dict[str, Any], now: datetime, batch_size: int = 50) -> int:
    """Batch-enrich CVE issue nodes with FIRST.org EPSS probability and percentile."""
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    issues_needing_epss: list[dict[str, Any]] = []
    cves_to_fetch: list[str] = []
    seen_cves: set[str] = set()

    for node in graph_data.get("nodes", []):
        if node.get("node_type") != "issue":
            continue
        cves = [c.upper() for c in (node.get("cve_ids") or []) if re.match(r"^CVE-\d{4}-\d{4,7}$", str(c), re.IGNORECASE)]
        if not cves:
            continue
        if node.get("epss_score") is not None and _is_fresh_timestamp(node.get("epss_updated_at"), now, max_age_hours=24):
            continue
        issues_needing_epss.append(node)
        for cve in cves:
            if cve not in seen_cves:
                seen_cves.add(cve)
                cves_to_fetch.append(cve)

    if not cves_to_fetch:
        return 0

    epss_map: dict[str, tuple[float, float]] = {}
    for idx in range(0, len(cves_to_fetch), batch_size):
        batch = cves_to_fetch[idx : idx + batch_size]
        try:
            resp = http_get(EPSS_API_URL, params={"cve": ",".join(batch)})
            for row in resp.json().get("data", []):
                cve_id = (row.get("cve") or "").upper()
                if not cve_id:
                    continue
                try:
                    epss_val = float(row.get("epss", 0.0))
                    pct_val = float(row.get("percentile", 0.0)) * 100.0
                    epss_map[cve_id] = (round(epss_val, 4), round(pct_val, 1))
                except (TypeError, ValueError):
                    continue
        except Exception as exc:
            logger.warning("EPSS batch fetch failed (batch %d): %s", idx // batch_size + 1, exc)

    enriched = 0
    for node in issues_needing_epss:
        best: Optional[tuple[float, float]] = None
        for cve in node.get("cve_ids") or []:
            hit = epss_map.get(str(cve).upper())
            if hit and (best is None or hit[0] > best[0]):
                best = hit
        if best is not None:
            node["epss_score"] = best[0]
            node["epss_percentile"] = best[1]
            node["epss_updated_at"] = now_iso
            enriched += 1

    logger.info("EPSS enrichment complete (%d/%d CVE issues enriched across %d unique CVEs).", enriched, len(issues_needing_epss), len(cves_to_fetch))
    return enriched


def compute_priority_score(node: dict[str, Any]) -> int:
    """Compute deterministic 0-100 composite triage score combining CVSS, KEV, ransomware, EPSS, PoC, and Shodan."""
    cvss = node.get("cvss_score")
    if isinstance(cvss, (int, float)):
        score = float(cvss) * 4.5
    else:
        sev_base = {"Critical": 38.0, "High": 28.0, "Medium": 18.0, "Info": 8.0}
        score = sev_base.get(node.get("severity", "Info"), 10.0)

    if node.get("cisa_kev"):
        score += 25.0
    if str(node.get("ransomware_use", "")).lower() == "known":
        score += 12.0

    epss = node.get("epss_score")
    if isinstance(epss, (int, float)):
        score += float(epss) * 15.0

    if node.get("has_poc") or node.get("poc_refs"):
        score += 5.0

    exp_total = (node.get("shodan_exposure") or {}).get("total")
    if isinstance(exp_total, (int, float)) and exp_total > 0:
        score += 5.0 if exp_total >= 1000 else 2.0

    return int(min(100, max(0, round(score))))


def update_priority_scores(graph_data: dict[str, Any]) -> None:
    for node in graph_data.get("nodes", []):
        if node.get("node_type") == "issue":
            node["priority_score"] = compute_priority_score(node)


def main() -> int:
    parser = argparse.ArgumentParser(description="Update CyberFeed daily threat intelligence brain map.")
    parser.add_argument("--hours", type=int, default=24, help="Lookback window in hours (default: 24)")
    parser.add_argument("--archive-days", type=int, default=30, help="Rolling archive window in days (default: 30)")
    parser.add_argument("--model", type=str, default=None, help=f"Gemini model ID (default: {DEFAULT_GEMINI_MODEL} or GEMINI_MODEL env var)")
    parser.add_argument("--dry-run", action="store_true", help="Fetch feeds and deduplicate without calling Gemini or writing output")
    parser.add_argument("--enrich-only", action="store_true", help="Backfill KEV metadata, EPSS scores, Shodan counts, and priority scores on existing brain-map.json without calling Gemini")
    args = parser.parse_args()

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=args.hours)

    logger.info("Starting CyberFeed pipeline (lookback=%dh, archive=%dd)", args.hours, args.archive_days)

    kev_items, kev_stat, kev_by_cve = fetch_cisa_kev(cutoff)

    if args.enrich_only:
        existing_data = load_existing_data(DATA_FILE)
        enrich_kev_catalog_metadata(existing_data, kev_by_cve)
        enrich_epss_scores(existing_data, now=now)
        shodan_key = os.getenv("SHODAN_API_KEY", "").strip()
        enrich_shodan_exposure(existing_data, api_key=shodan_key, now=now)
        update_priority_scores(existing_data)
        existing_data.setdefault("meta", {})["generated_at"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        with DATA_FILE.open("w", encoding="utf-8") as fh:
            json.dump(existing_data, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        logger.info("Enrich-only update saved %s (%d nodes).", DATA_FILE, len(existing_data.get("nodes", [])))
        return 0

    nvd_items, nvd_stat = fetch_nvd_recent(cutoff, now)
    nist_items, nist_stat = fetch_rss_feed(NIST_RSS_URL, "NIST Cybersecurity RSS", cutoff, max_items=6)
    thn_items, thn_stat = fetch_rss_feed(THN_RSS_URL, "The Hacker News", cutoff, max_items=8)
    bc_items, bc_stat = fetch_rss_feed(BLEEPING_RSS_URL, "BleepingComputer", cutoff, max_items=8)

    raw_items = kev_items + nvd_items + nist_items + thn_items + bc_items
    source_stats = [kev_stat, nvd_stat, nist_stat, thn_stat, bc_stat]
    logger.info("Fetched %d total raw items across 5 sources", len(raw_items))

    existing_data = load_existing_data(DATA_FILE)
    nodes_by_id = {n["id"]: n for n in existing_data.get("nodes", []) if "id" in n}
    new_items = deduplicate_raw_items(raw_items, nodes_by_id)
    logger.info("%d net-new items after deduplication", len(new_items))

    if args.dry_run:
        logger.info("Dry-run complete. Sample new titles: %s", [i["title"] for i in new_items[:5]])
        return 0

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    model_name = args.model or os.getenv("GEMINI_MODEL", "").strip() or DEFAULT_GEMINI_MODEL
    classified: list[ClassifiedAdvisory] = []
    if new_items:
        if not api_key:
            logger.error("GEMINI_API_KEY is not set; cannot classify %d new items.", len(new_items))
            return 1
        classified = classify_with_gemini(new_items, api_key=api_key, model_name=model_name)
        logger.info("Classified %d items via %s", len(classified), model_name)
    else:
        logger.info("No new advisories to classify; refreshing timestamps and pruning >%d-day archive.", args.archive_days)

    raw_by_id = {item["raw_id"]: item for item in new_items}
    updated_data = merge_and_prune(
        existing_data=existing_data,
        raw_by_id=raw_by_id,
        classified_items=classified,
        source_stats=source_stats,
        archive_days=args.archive_days,
        now=now,
    )

    enrich_kev_catalog_metadata(updated_data, kev_by_cve)
    enrich_epss_scores(updated_data, now=now)

    shodan_key = os.getenv("SHODAN_API_KEY", "").strip()
    enrich_shodan_exposure(updated_data, api_key=shodan_key, now=now)
    update_priority_scores(updated_data)

    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    with DATA_FILE.open("w", encoding="utf-8") as fh:
        json.dump(updated_data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")

    logger.info(
        "Saved %s (%d nodes, %d edges)",
        DATA_FILE,
        len(updated_data["nodes"]),
        len(updated_data["edges"]),
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
