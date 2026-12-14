#!/usr/bin/env python3
"""
CyberFeed Automated Weekly Threat Intelligence & Exposure Digest Generator.

Reads the last 7 days of advisories from public/data/brain-map.json alongside
aggregate Shodan snapshot telemetry, generates an authentic TLP:CLEAR weekly
threat advisory under public/data/reports/, and updates index.json.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from dateutil import parser as date_parser
from google import genai
from google.genai import types

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("cyberfeed-weekly-report")

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_FILE = REPO_ROOT / "public" / "data" / "brain-map.json"
REPORTS_DIR = REPO_ROOT / "public" / "data" / "reports"
REPORTS_INDEX_FILE = REPORTS_DIR / "index.json"

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"


def parse_dt(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = date_parser.parse(str(value))
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def pick_weekly_issues(nodes: list[dict[str, Any]], now: datetime, days: int = 7) -> list[dict[str, Any]]:
    cutoff = now - timedelta(days=days)
    sev_rank = {"Critical": 0, "High": 1, "Medium": 2, "Info": 3}
    recent = []
    for node in nodes:
        if node.get("node_type") != "issue":
            continue
        dt = parse_dt(node.get("published_at") or node.get("date"))
        if dt and dt >= cutoff:
            recent.append(node)

    recent.sort(
        key=lambda n: (
            0 if n.get("cisa_kev") else 1,
            sev_rank.get(n.get("severity", "Info"), 9),
            -(float(n.get("cvss_score") or 0.0)),
            n.get("published_at") or n.get("date") or "",
        )
    )
    return recent


def _clean_cell(text: Any) -> str:
    return re.sub(r"\s+", " ", str(text or "")).replace("|", "/").strip()


def _format_controls(item: dict[str, Any], limit: int = 3) -> str:
    ctrls = item.get("controls") or []
    parts: list[str] = []
    for c in ctrls[:limit]:
        if isinstance(c, dict):
            fw = c.get("framework", "").strip()
            cid = c.get("id", "").strip()
            label = f"{fw} {cid}".strip()
            if label:
                parts.append(label)
        elif str(c).strip():
            parts.append(str(c).strip())
    return ", ".join(parts) or "Standard Patch / Hardening"


def _is_policy_item(item: dict[str, Any]) -> bool:
    if item.get("domain") == "domain-grc":
        return True
    blob = f"{item.get('label', '')} {item.get('summary', '')}".lower()
    return bool(re.search(r"\b(policy|compliance|mandate|regulation|regulatory|nist|iso\s*27001|gdpr|dora|nis2|governance|audit)\b", blob))


def build_deterministic_markdown(
    report_id: str,
    week_label: str,
    date_str: str,
    issues: list[dict[str, Any]],
    snapshot: dict[str, Any],
    exec_summary: Optional[str] = None,
) -> str:
    lead = issues[0] if issues else {}
    kev_count = sum(1 for n in issues if n.get("cisa_kev"))
    crit_count = sum(1 for n in issues if n.get("severity") == "Critical")
    high_count = sum(1 for n in issues if n.get("severity") == "High")
    med_count = sum(1 for n in issues if n.get("severity") == "Medium")
    info_count = sum(1 for n in issues if n.get("severity") == "Info")

    cve_issues = [n for n in issues if n.get("cve_ids")]
    all_cve_ids = sorted({c for n in cve_issues for c in (n.get("cve_ids") or [])})
    kev_or_crit = [n for n in issues if n.get("cisa_kev") or n.get("severity") == "Critical"]
    policy_items = [n for n in issues if _is_policy_item(n)]
    non_cve_items = [n for n in issues if not n.get("cve_ids") and n not in policy_items]

    default_summary = (
        f"Over the trailing 7 days, CyberFeed analyzed **{len(issues)}** security advisories across all 6 domains, "
        f"including **{len(all_cve_ids)}** tracked CVEs, **{kev_count}** actively exploited CISA KEV items, "
        f"**{crit_count}** Critical alerts, and **{len(policy_items)}** Governance, Risk, Compliance & Policy updates, "
        f"led by **{lead.get('label', 'critical perimeter and AI ecosystem risks')}**."
    )

    lines = [
        f"# Weekly Threat Intelligence, CVE, Policy & Remediation Report ({week_label})",
        "",
        "| Metadata | Value |",
        "| :--- | :--- |",
        f"| **Report ID** | `{report_id}` |",
        "| **Classification** | `TLP:CLEAR` (Public Community Distribution) |",
        f"| **Date Issued** | `{date_str}` |",
        f"| **Coverage Window** | Trailing 7 Days (`{len(issues)}` total advisories • `{len(all_cve_ids)}` CVEs • `{len(policy_items)}` Policy/GRC updates) |",
        f"| **Severity Breakdown** | Critical: `{crit_count}` • High: `{high_count}` • Medium: `{med_count}` • Info: `{info_count}` • CISA KEV: `{kev_count}` |",
        "| **Sources** | CISA KEV, NVD API v2.0, NIST, The Hacker News, BleepingComputer, Shodan Aggregate Telemetry |",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        "",
        exec_summary or default_summary,
        "",
        "---",
        "",
        "## 2. 7-Day Domain & Telemetry Breakdown",
        "",
        "| Security Domain | Advisories | Critical | High | Medium / Info | Tracked CVEs |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]

    domain_groups: dict[str, list[dict[str, Any]]] = {}
    for item in issues:
        dom = item.get("domain_label") or item.get("domain") or "Other"
        domain_groups.setdefault(dom, []).append(item)

    for dom_label, dom_items in sorted(domain_groups.items(), key=lambda kv: -len(kv[1])):
        d_crit = sum(1 for x in dom_items if x.get("severity") == "Critical")
        d_high = sum(1 for x in dom_items if x.get("severity") == "High")
        d_mi = sum(1 for x in dom_items if x.get("severity") in ("Medium", "Info"))
        d_cves = sum(1 for x in dom_items if x.get("cve_ids"))
        lines.append(f"| **{dom_label}** | `{len(dom_items)}` | `{d_crit}` | `{d_high}` | `{d_mi}` | `{d_cves}` |")

    lines.extend(
        [
            "",
            "---",
            "",
            f"## 3. Priority CISA KEV & Critical Vulnerabilities ({len(kev_or_crit)} Advisories)",
            "",
            "| Severity | Reference / CVE | CVSS | Advisory Title | Affected Tech | Remediation |",
            "| :--- | :--- | :---: | :--- | :--- | :--- |",
        ]
    )

    for item in kev_or_crit:
        cves = ", ".join(item.get("cve_ids") or []) or "Advisory"
        sev = f"{item.get('severity', 'Info')}{' (KEV)' if item.get('cisa_kev') else ''}"
        cvss = f"{item['cvss_score']:.1f}" if isinstance(item.get("cvss_score"), (int, float)) else "N/A"
        title = _clean_cell(item.get("label", ""))
        tech = _clean_cell(", ".join((item.get("affected_tech") or [])[:3]) or "Multiple / See Advisory")
        rem = _clean_cell(item.get("remediation") or "Apply official vendor patches and restrict external exposure.")
        lines.append(f"| **{sev}** | `{cves}` | `{cvss}` | {title} | {tech} | {rem} |")

    lines.extend(
        [
            "",
            "---",
            "",
            f"## 4. Complete Weekly CVE Register ({len(cve_issues)} CVE Advisories / {len(all_cve_ids)} CVEs)",
            "",
            "| CVE ID(s) | Severity | CVSS | Vulnerability Title | Affected Tech | Mapped Controls | Remediation |",
            "| :--- | :--- | :---: | :--- | :--- | :--- | :--- |",
        ]
    )

    for item in cve_issues:
        cves = ", ".join(item.get("cve_ids") or [])
        sev = f"{item.get('severity', 'Info')}{' (KEV)' if item.get('cisa_kev') else ''}"
        cvss = f"{item['cvss_score']:.1f}" if isinstance(item.get("cvss_score"), (int, float)) else "N/A"
        title = _clean_cell(item.get("label", ""))
        tech = _clean_cell(", ".join((item.get("affected_tech") or [])[:2]) or "See Advisory")
        ctrls = _clean_cell(_format_controls(item, limit=2))
        rem = _clean_cell(item.get("remediation") or "Apply official vendor security updates.")
        lines.append(f"| `{cves}` | **{sev}** | `{cvss}` | {title} | {tech} | {ctrls} | {rem} |")

    # Section 5: Policy, Governance & Compliance Updates + Top Mapped Controls
    ctrl_counts: dict[str, tuple[str, int]] = {}
    for item in issues:
        for c in item.get("controls") or []:
            if isinstance(c, dict):
                key = f"{c.get('framework', '').strip()} {c.get('id', '').strip()}".strip()
                title = str(c.get("title", "")).strip()
            else:
                key = str(c).strip()
                title = ""
            if key:
                prev_title, prev_cnt = ctrl_counts.get(key, (title, 0))
                ctrl_counts[key] = (prev_title or title, prev_cnt + 1)

    lines.extend(
        [
            "",
            "---",
            "",
            f"## 5. Policy, Governance & Compliance Updates ({len(policy_items)} Advisories)",
            "",
        ]
    )

    if policy_items:
        lines.extend(
            [
                "| Date | Severity | Policy / Regulatory Update | Summary & Action Required |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for item in policy_items:
            p_date = item.get("date", date_str)
            p_sev = item.get("severity", "Info")
            p_title = _clean_cell(item.get("label", ""))
            p_body = _clean_cell(f"{item.get('summary', '')} Remediation: {item.get('remediation', '')}")
            lines.append(f"| `{p_date}` | **{p_sev}** | {p_title} | {p_body} |")
    else:
        lines.append("No dedicated GRC or policy advisories were published in this 7-day window.")

    if ctrl_counts:
        lines.extend(
            [
                "",
                "### Top Mapped Compliance & Security Controls Triggered This Week",
                "",
                "| Framework Control | Control Title | Weekly Advisories Mapped |",
                "| :--- | :--- | :---: |",
            ]
        )
        for key, (title, cnt) in sorted(ctrl_counts.items(), key=lambda kv: -kv[1][1])[:10]:
            lines.append(f"| `{key}` | {_clean_cell(title) or 'Security & Compliance Control'} | `{cnt}` |")

    # Section 6: Threat Actor, AI, Cloud & Endpoint Non-CVE Advisories
    if non_cve_items:
        lines.extend(
            [
                "",
                "---",
                "",
                f"## 6. Threat Campaigns, AI, Cloud & Endpoint Advisories ({len(non_cve_items)} Non-CVE Items)",
                "",
                "| Date | Domain | Severity | Advisory Title | Remediation / Action |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for item in non_cve_items:
            a_date = item.get("date", date_str)
            a_dom = _clean_cell(item.get("domain_label", ""))
            a_sev = item.get("severity", "Info")
            a_title = _clean_cell(item.get("label", ""))
            a_rem = _clean_cell(item.get("remediation") or item.get("summary") or "Review advisory details.")
            lines.append(f"| `{a_date}` | {a_dom} | **{a_sev}** | {a_title} | {a_rem} |")

    # Section 7: Global Internet Exposure Snapshot
    ports = (snapshot or {}).get("ports") or []
    if ports:
        lines.extend(
            [
                "",
                "---",
                "",
                "## 7. Global Internet Exposure Snapshot (Shodan)",
                "",
                "| Port / Service | Global Exposed Hosts | Top Countries | Security Guidance |",
                "| :--- | :---: | :--- | :--- |",
            ]
        )
        for p in ports[:8]:
            top_c = ", ".join(f"{c['name']} ({c['count']:,})" for c in (p.get("countries") or [])[:3])
            guidance = (
                "Restrict from public WAN; enforce VPN/VPC isolation"
                if str(p.get("port")) in {"445", "6379", "27017", "11434", "3389"}
                else "Verify TLS, auth, and patch posture"
            )
            lines.append(f"| `Port {p['port']}` ({p['label']}) | `{p['total']:,}` | {top_c or 'Global'} | {guidance} |")

    lines.extend(
        [
            "",
            "---",
            "",
            "## 8. Consolidated Defensive Remediation Playbook",
            "",
            "1. **Emergency Patching (CISA KEV & Critical CVEs):** Immediately deploy vendor fixes for all `CISA KEV` and `Critical` vulnerabilities listed in Sections 3 and 4, prioritizing perimeter gateways, mail servers, web frameworks, and remote access tools.",
            "2. **Attack Surface Reduction:** Verify organizational domains and cloud ASNs to close exposed management, database, and AI inference ports (`3389`, `445`, `6379`, `27017`, `11434`) from `0.0.0.0/0`.",
            "3. **Policy & Governance Alignment:** Enforce documented controls triggered this week (`NIST CSF 2.0`, `NIST AI RMF`, `ISO/IEC 27001`, `OWASP LLM Top 10`), including telecom/MFA binding rules, AI usage guardrails, and patch SLA tracking.",
            "4. **Threat Hunting & Detection:** Monitor endpoint/network telemetry for post-exploitation TTPs associated with active ransomware, in-memory loaders, and malicious browser extensions or agent tool chains.",
            "",
            "---",
            "",
            "## 9. References",
            "",
            "- **Interactive Threat Brain Map & Exposure Explorer:** https://ihackpy.github.io/CyberFeed/",
        ]
    )
    return "\n".join(lines) + "\n"


def generate_executive_summary_with_gemini(
    issues: list[dict[str, Any]],
    cve_count: int,
    policy_count: int,
    api_key: str,
    model_name: str,
) -> Optional[str]:
    client = genai.Client(api_key=api_key)
    kev_titles = [n.get("label", "") for n in issues if n.get("cisa_kev")][:6]
    policy_titles = [n.get("label", "") for n in issues if _is_policy_item(n)][:4]
    prompt = (
        "Write one concise, crisp 3-4 sentence Executive Summary paragraph for a TLP:CLEAR Weekly Threat "
        "Intelligence Report aimed at CISOs and SOC teams. Use ONLY these verified facts—do not invent numbers "
        "or add headings, markdown lists, personal URLs, or backend details:\n"
        f"- Total advisories tracked (7 days): {len(issues)}\n"
        f"- Distinct CVEs: {cve_count}\n"
        f"- Critical: {sum(1 for n in issues if n.get('severity') == 'Critical')}, "
        f"High: {sum(1 for n in issues if n.get('severity') == 'High')}, "
        f"CISA KEV: {sum(1 for n in issues if n.get('cisa_kev'))}\n"
        f"- Policy / GRC updates: {policy_count}\n"
        f"- Lead CISA KEV threats: {kev_titles}\n"
        f"- Policy highlights: {policy_titles}\n"
    )
    resp = client.models.generate_content(
        model=model_name,
        contents=prompt,
        config=types.GenerateContentConfig(temperature=0.2),
    )
    text = re.sub(r"\s+", " ", (resp.text or "").strip())
    return text if len(text) > 60 else None


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate weekly CyberFeed threat intelligence report.")
    parser.add_argument("--days", type=int, default=7, help="Lookback window in days (default: 7)")
    parser.add_argument("--force", action="store_true", help="Overwrite existing report for the current ISO week")
    parser.add_argument("--no-llm", action="store_true", help="Skip Gemini narrative polish")
    parser.add_argument("--dry-run", action="store_true", help="Preview report selection without writing files")
    args = parser.parse_args()

    if not DATA_FILE.exists():
        logger.error("Missing %s", DATA_FILE)
        return 1

    data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    now = datetime.now(timezone.utc)
    iso_year, iso_week, _ = now.isocalendar()
    week_label = f"{iso_year}-W{iso_week:02d}"
    date_str = now.strftime("%Y-%m-%d")
    report_id = f"CF-TI-{now.strftime('%Y-%m%d')}-WEEKLY"

    recent_issues = pick_weekly_issues(data.get("nodes", []), now=now, days=args.days)
    if not recent_issues:
        logger.info("No issues found in last %d days; skipping report generation.", args.days)
        return 0

    existing_index = {"updated_at": "", "reports": []}
    if REPORTS_INDEX_FILE.exists():
        existing_index = json.loads(REPORTS_INDEX_FILE.read_text(encoding="utf-8"))

    existing_weeks = {r.get("week") for r in existing_index.get("reports", [])}
    if week_label in existing_weeks and not args.force and not args.dry_run:
        logger.info("Report for %s already exists in index.json; pass --force to regenerate.", week_label)
        return 0

    all_cves = sorted({c for n in recent_issues for c in (n.get("cve_ids") or [])})
    policy_count = sum(1 for n in recent_issues if _is_policy_item(n))
    snapshot = (data.get("meta") or {}).get("shodan_snapshot") or {}

    exec_summary: Optional[str] = None
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if api_key and not args.no_llm and not args.dry_run:
        try:
            model_name = os.getenv("GEMINI_MODEL", "").strip() or DEFAULT_GEMINI_MODEL
            exec_summary = generate_executive_summary_with_gemini(
                recent_issues,
                cve_count=len(all_cves),
                policy_count=policy_count,
                api_key=api_key,
                model_name=model_name,
            )
        except Exception as exc:
            logger.warning("Gemini summary polish failed (%s); keeping deterministic summary.", exc)

    draft_md = build_deterministic_markdown(
        report_id,
        week_label,
        date_str,
        recent_issues,
        snapshot,
        exec_summary=exec_summary,
    )

    lead = recent_issues[0]
    lead_tech = (lead.get("affected_tech") or [""])[0]
    exp_query = f'product:"{lead_tech}"' if lead_tech else "port:11434"

    entry = {
        "id": report_id,
        "week": week_label,
        "date": date_str,
        "title": f"Weekly Vulnerability, CVE, Policy & Remediation Report ({week_label})",
        "summary": (
            f"Trailing {args.days}-day digest covering {len(recent_issues)} advisories, "
            f"{len(all_cves)} tracked CVEs, {policy_count} Policy/GRC updates, and full remediations."
        ),
        "tlp": "TLP:CLEAR",
        "domain": lead.get("domain", "domain-vuln"),
        "domain_label": lead.get("domain_label", "Vulnerabilities & Exploits"),
        "severity": lead.get("severity", "High"),
        "cvss_score": lead.get("cvss_score"),
        "cve_ids": all_cves,
        "tags": [week_label, "Weekly Report", "CVEs", "Policy & GRC", "Remediation"],
        "markdown_file": f"public/data/reports/{report_id}.md",
        "brain_map_node_id": lead.get("id"),
        "exposure_mode": "query",
        "exposure_query": exp_query,
    }

    if args.dry_run:
        logger.info("Dry-run: would generate %s (%d issues, %d CVEs, %d policies)", report_id, len(recent_issues), len(all_cves), policy_count)
        return 0

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    md_path = REPORTS_DIR / f"{report_id}.md"
    md_path.write_text(draft_md, encoding="utf-8")

    reports = [
        r for r in existing_index.get("reports", [])
        if r.get("id") != report_id and r.get("week") != week_label
    ]
    reports.insert(0, entry)
    updated_index = {
        "updated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "reports": reports,
    }
    REPORTS_INDEX_FILE.write_text(json.dumps(updated_index, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    logger.info("Published weekly report %s (%s)", report_id, md_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
