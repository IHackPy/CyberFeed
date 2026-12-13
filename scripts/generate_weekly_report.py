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


def build_deterministic_markdown(
    report_id: str,
    week_label: str,
    date_str: str,
    top_issues: list[dict[str, Any]],
    snapshot: dict[str, Any],
) -> str:
    lead = top_issues[0] if top_issues else {}
    kev_count = sum(1 for n in top_issues if n.get("cisa_kev"))
    crit_count = sum(1 for n in top_issues if n.get("severity") == "Critical")
    high_count = sum(1 for n in top_issues if n.get("severity") == "High")

    lines = [
        f"# Weekly Threat Intelligence & Exposure Digest ({week_label})",
        "",
        "| Metadata | Value |",
        "| :--- | :--- |",
        f"| **Report ID** | `{report_id}` |",
        "| **Classification** | `TLP:CLEAR` (Public Community Distribution) |",
        f"| **Date Issued** | `{date_str}` |",
        f"| **Coverage Window** | Trailing 7 Days (`{len(top_issues)}` tracked advisories) |",
        f"| **Priority Breakdown** | Critical: `{crit_count}` • High: `{high_count}` • CISA KEV: `{kev_count}` |",
        "| **Sources** | CISA KEV, NVD API v2.0, NIST, The Hacker News, BleepingComputer, Shodan Aggregate Telemetry |",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        "",
        (
            f"Over the trailing 7 days, CyberFeed tracked **{len(top_issues)}** security advisories, led by "
            f"**{lead.get('label', 'critical perimeter and AI ecosystem risks')}**. "
            "Priority attention should be directed toward actively exploited vulnerabilities (CISA KEV), "
            "unauthenticated network RCEs, and exposed remote/AI inference infrastructure."
        ),
        "",
        "---",
        "",
        "## 2. Priority Advisories",
        "",
        "| Severity | CVE / Reference | Advisory Title | Domain | Remediation Priority |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]

    for item in top_issues[:8]:
        cves = ", ".join(item.get("cve_ids") or []) or "Advisory"
        sev = f"{item.get('severity', 'Info')}{' (KEV)' if item.get('cisa_kev') else ''}"
        title = str(item.get("label", "")).replace("|", "/")
        dom = item.get("domain_label", item.get("domain", ""))
        rem = str(item.get("remediation", "Apply vendor patches and restrict exposure.")).replace("|", "/")[:110]
        lines.append(f"| **{sev}** | `{cves}` | {title} | {dom} | {rem} |")

    ports = (snapshot or {}).get("ports") or []
    if ports:
        lines.extend(
            [
                "",
                "---",
                "",
                "## 3. Global Internet Exposure Snapshot",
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
            "## 4. Recommended Defensive Actions",
            "",
            "1. Prioritize patching for all **CISA KEV** and **Critical / High network-reachable CVEs** listed above.",
            "2. Audit external organizational domains and cloud ASNs to close exposed admin, database, and AI inference ports (`3389`, `445`, `6379`, `27017`, `11434`).",
            "3. Enforce MFA, least-privilege IAM, and strict egress filtering across cloud and AI agentic workloads.",
            "",
            "---",
            "",
            "## 5. References",
            "",
            "- **Interactive Threat Brain Map & Exposure Explorer:** https://ihackpy.github.io/CyberFeed/",
        ]
    )
    return "\n".join(lines) + "\n"


def polish_with_gemini(draft_md: str, api_key: str, model_name: str) -> str:
    client = genai.Client(api_key=api_key)
    prompt = (
        "You are a senior Cybersecurity Threat Intelligence analyst. Refine the following TLP:CLEAR "
        "weekly advisory report so the Executive Summary and Recommended Defensive Actions read clearly "
        "and professionally for CISOs and SOC teams. Keep ALL numbers, CVE IDs, tables, and Markdown "
        "formatting strictly accurate and unchanged. Do NOT add promotional text, personal URLs, or "
        "backend/proxy details. Return Markdown only.\n\n"
        f"{draft_md}"
    )
    resp = client.models.generate_content(
        model=model_name,
        contents=prompt,
        config=types.GenerateContentConfig(temperature=0.2),
    )
    text = (resp.text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:markdown|md)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    return text + "\n" if text and "# " in text else draft_md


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

    snapshot = (data.get("meta") or {}).get("shodan_snapshot") or {}
    draft_md = build_deterministic_markdown(report_id, week_label, date_str, recent_issues, snapshot)

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if api_key and not args.no_llm and not args.dry_run:
        try:
            model_name = os.getenv("GEMINI_MODEL", "").strip() or DEFAULT_GEMINI_MODEL
            draft_md = polish_with_gemini(draft_md, api_key=api_key, model_name=model_name)
        except Exception as exc:
            logger.warning("Gemini polish failed (%s); keeping deterministic advisory.", exc)

    lead = recent_issues[0]
    lead_tech = (lead.get("affected_tech") or [""])[0]
    exp_query = f'product:"{lead_tech}"' if lead_tech else "port:11434"

    entry = {
        "id": report_id,
        "week": week_label,
        "date": date_str,
        "title": f"Weekly Threat & Exposure Digest ({week_label}): {lead.get('label', 'Priority Advisories')}",
        "summary": f"Trailing {args.days}-day summary across {len(recent_issues)} tracked advisories and global port exposure telemetry.",
        "tlp": "TLP:CLEAR",
        "domain": lead.get("domain", "domain-vuln"),
        "domain_label": lead.get("domain_label", "Vulnerabilities & Exploits"),
        "severity": lead.get("severity", "High"),
        "cvss_score": lead.get("cvss_score"),
        "cve_ids": [c for n in recent_issues[:8] for c in (n.get("cve_ids") or [])][:10],
        "tags": [week_label, "Weekly Digest", lead.get("domain_label", "Threat Intel")],
        "markdown_file": f"public/data/reports/{report_id}.md",
        "brain_map_node_id": lead.get("id"),
        "exposure_mode": "query",
        "exposure_query": exp_query,
    }

    if args.dry_run:
        logger.info("Dry-run: would generate %s (%d issues, lead=%s)", report_id, len(recent_issues), lead.get("id"))
        return 0

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    md_path = REPORTS_DIR / f"{report_id}.md"
    md_path.write_text(draft_md, encoding="utf-8")

    reports = [r for r in existing_index.get("reports", []) if r.get("id") != report_id]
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
