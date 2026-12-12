# CyberFeed — Daily Threat Intelligence Brain Map

**Live Dashboard:** https://ihackpy.github.io/CyberFeed/  
**Repository:** https://github.com/IHackPy/CyberFeed

CyberFeed is a self-updating, static cybersecurity command-center dashboard that transforms daily threat advisories, CVEs, and regulatory updates into an interactive **Knowledge Graph / Brain Map** hosted on GitHub Pages.

---

## Demo Walkthrough

https://github.com/user-attachments/assets/851af97f-77d2-4c57-9ea9-58d4a1e63138

---

## CyberFeed Security Suite

CyberFeed serves as the unified umbrella for three complementary open-source security platforms:

| Module | Purpose | Live App | Repository |
| :--- | :--- | :--- | :--- |
| **Threat Brain Map** | Daily AI-classified threat intelligence graph across 6 core cybersecurity domains | https://ihackpy.github.io/CyberFeed/ | https://github.com/IHackPy/CyberFeed |
| **ScopeGuard *by CyberFeed*** | Zero-trust, 100% client-side AI Agent & MCP Permission Auditor (`mcp.json`, Agent manifests, OpenAPI) | https://ihackpy.github.io/ScopeGuard/ | https://github.com/IHackPy/ScopeGuard |
| **CyberFeed CRXVet** | Zero-paid-API, 100% client-side Browser Extension Security & Privacy Auditor (`.crx`, `.zip`, OSV.dev CVEs) | https://ihackpy.github.io/CyberFeedCRXVet/ | https://github.com/IHackPy/CyberFeedCRXVet |
| **Exposure Explorer** | Live Organization, Port, and IPv4 Shodan exposure radar correlated with Brain Map threats (`0` query credits) | https://ihackpy.github.io/CyberFeed/ | [workers/](workers/) |

Inside the CyberFeed UI, **ScopeGuard** and **CRXVet** are integrated via:
1. **Header Suite Switcher (`CyberFeed Suite`)**: One-click overview modals & launchers for ScopeGuard and CRXVet right from the command bar.
2. **Native Brain Map Defense Nodes**: `ScopeGuard • MCP Auditor` is anchored under **AI & Agentic Security**, and `CRXVet • Extension Auditor` is anchored under **Endpoint & Network**.
3. **Contextual Drawer Actions**: Selecting AI/MCP advisories displays **Audit MCP / Agent Config in ScopeGuard**, and selecting browser/extension/endpoint advisories displays **Audit Browser Extension in CRXVet**.

---

## What It Does

Every day, an automated pipeline ingests the last 24 hours of cybersecurity intelligence from 5 authoritative feeds, classifies and enriches each item with Google Gemini (`google-genai` SDK with Structured Outputs), links related CVEs, vendors, MITRE ATT&CK TTPs, and NIST/ISO/OWASP controls, and merges everything into a rolling **30-day archive** (`public/data/brain-map.json`).

### The 6 Core Security Domains
Centered around **Cybersecurity Landscape**, intelligence branches into 6 core domains:
1. **Vulnerabilities & Exploits** — Zero-days, CISA Known Exploited Vulnerabilities (KEV), high-CVSS NVD disclosures, and active exploits.
2. **AI & Agentic Security** — LLM prompt injection, Model Context Protocol (MCP) tool poisoning, RAG/memory poisoning, and AI supply-chain risks.
3. **Cloud & SaaS Security** — IAM/OAuth token theft, Microsoft Entra ID, Kubernetes/container escapes, and CI/CD secret exposure.
4. **GRC & Regulatory Compliance** — NIST CSF 2.0, NIST AI RMF, ISO/IEC 27001, EU DORA/NIS2, and governance overlays.
5. **Endpoint & Network** — Kernel/BYOVD EDR bypasses, OS privilege escalation, routers, and BGP/network advisories.
6. **Threat Actors & TTPs (MITRE ATT&CK)** — Tracked APTs, RaaS affiliates, malware campaigns, and behavioral techniques.

---

## How to Use the Dashboard

### 1. View Modes (Top-Right Toggle)
- **Brain Map (Default):** 360° orbital constellation with *Cybersecurity Landscape* centered, the 6 domain hubs arranged radially with live issue counts, and issues fanned outward in staggered rings.
- **Mind Map:** Bilateral left-right tree splitting 3 domains to the left wing and 3 domains to the right wing.
- **Graph:** Force-directed knowledge graph (`fcose` / `cose`) revealing cross-domain correlations (shared CVEs, vendors, MITRE TTPs, and controls).

### 2. Search & Filtering
- **Search Bar (`/` shortcut):** Filter in real time by CVE ID (e.g., `CVE-2026-48120`), vendor, MITRE technique (`T1190`), control ID (`PR.PS-01`, `A.8.8`, `LLM01`), or keyword. Press `Esc` to clear selection/close the drawer.
- **Severity Filter:** `All`, `Critical`, `High`, `Medium`, `Info`.
- **Archive Filter:** Switch between `Rolling 30 Days`, `Last 24 Hours`, `Last 7 Days`, or any specific archived date (`YYYY-MM-DD`).
- **Domain Quick-Filter Bar:** Isolate a single domain or return to `All Domains`.

### 3. Exploring Nodes & the Intelligence Drawer
- **Click any node** to highlight its 1-hop neighborhood and open the right-hand **Intelligence Drawer** showing:
  - Severity & `CISA KEV` badges
  - **CVSS score gauge & vector string**
  - Full intelligence summary
  - Clickable **CVE links** (NVD), **Affected Technology & Vendors**, and **MITRE ATT&CK TTPs**
  - **Mapped NIST / ISO 27001 / OWASP controls** and **Recommended Remediation**
  - Clickable **Connected Graph Nodes** and the **Primary Source Advisory** link
- **Double-click** any domain node to collapse/expand its branch.
- **Canvas Toolbar (Bottom-Left):**
  - `+` / `-` / `Fit`: Zoom and fit graph to screen.
  - `Entities: Focused` / `Entities: All`: By default in `Brain Map` and `Mind Map`, Vendor/TTP/Control satellites stay tucked away until you click an issue (keeping the canvas clean); toggle to `Entities: All` to display every entity node at once.
  - `Expand All` / `Core Only`: Expand all branches + entities or collapse down to the 6 core domains.
  - **Node Taxonomy (`+`):** Top-left collapsible legend explaining node shapes and severity colors.

---

## Project Structure

```text
CyberFeed/
├── index.html                          # Dashboard entry point (GitHub Pages root)
├── css/styles.css                      # Dark-mode command-center styling
├── js/app.js                           # Cytoscape.js radial, bilateral & force-graph engine
├── public/data/brain-map.json          # Rolling 30-day threat intelligence graph dataset
├── scripts/update_brain_map.py         # Daily ingestion, Gemini classification & merge pipeline
├── requirements.txt                    # Python dependencies
├── .nojekyll                           # Disables Jekyll processing on GitHub Pages
└── .github/workflows/daily-update.yml  # Scheduled GitHub Actions automation
```

---

## Automated Daily Pipeline (`scripts/update_brain_map.py`)

### Data Sources (Last 24 Hours)
1. **CISA KEV JSON** (`known_exploited_vulnerabilities.json`)
2. **NVD API v2.0** (`services.nvd.nist.gov/rest/json/cves/2.0`)
3. **NIST Cybersecurity RSS** (`nist.gov/news-events/cybersecurity/rss.xml`)
4. **The Hacker News RSS** (`feeds.feedburner.com/TheHackersNews`)
5. **BleepingComputer RSS** (`bleepingcomputer.com/feed/`)

### AI Enrichment & Graph Maintenance
- Deduplicates incoming advisories against existing issues in `public/data/brain-map.json` (and automatically upgrades an existing CVE node to `Critical` + `cisa_kev: true` if CISA KEV newly lists it).
- Uses the `google-genai` SDK (`gemini-3.5-flash-lite` by default, with exponential backoff retries on `429`/`5xx` and automatic model fallbacks) + Pydantic `response_schema` (`ClassifiedAdvisoryBatch`) for strict JSON output.
- Links canonical Vendor, MITRE ATT&CK TTP, and GRC Control nodes plus cross-issue `related_to` edges for shared CVEs.
- Prunes issue nodes older than 30 days along with any orphaned entity nodes.

---

## GitHub Actions & Secrets Setup

The workflow [.github/workflows/daily-update.yml](.github/workflows/daily-update.yml) runs automatically every day at **02:00 UTC (07:30 AM IST)** and can also be triggered anytime via **Actions → Daily Threat Intelligence Brain Map Update → Run workflow**.

1. **Secrets** (**Settings → Secrets and variables → Actions**):
   - `GEMINI_API_KEY` *(required)* — Your Google Gemini API key.
   - `NVD_API_KEY` *(optional)* — Increases NVD API v2.0 rate limits.
   - `SHODAN_API_KEY` *(optional)* — Enriches daily Brain Map vendors, issues, and watched ports via `/shodan/host/count` (`0` query credits). See [workers/README.md](workers/README.md) to deploy the companion Cloudflare Worker for live in-browser Org/Port lookups.
2. **GitHub Pages** (**Settings → Pages**):
   - Source: **Deploy from a branch** → **`main`** → **`/ (root)`**.

---

## Running Locally

### 1. Preview the Dashboard
*(Browsers block `fetch('public/data/brain-map.json')` over `file://`, so serve over HTTP.)*

```powershell
& "C:\Users\ihack\AppData\Local\Python\bin\python.exe" -m http.server 8080
```
Open **http://localhost:8080/** in your browser.

### 2. Run the Intelligence Pipeline Locally
```powershell
# Install dependencies (first time)
& "C:\Users\ihack\AppData\Local\Python\bin\python.exe" -m pip install -r requirements.txt

# Dry-run feed fetch & deduplication check (no Gemini API call)
& "C:\Users\ihack\AppData\Local\Python\bin\python.exe" scripts/update_brain_map.py --dry-run

# Full update with Gemini classification
$env:GEMINI_API_KEY = "YOUR_GEMINI_API_KEY"
& "C:\Users\ihack\AppData\Local\Python\bin\python.exe" scripts/update_brain_map.py --hours 24 --archive-days 30
```

#### Useful CLI Options
- `--hours 24`: Lookback window in hours (default `24`).
- `--archive-days 30`: Rolling retention window in days (default `30`).
- `--model <model-id>`: Override the Gemini model (or set `GEMINI_MODEL` env var).
- `--dry-run`: Fetch and deduplicate feeds without calling Gemini or writing `brain-map.json`.

---

## License

Licensed under the **Apache License, Version 2.0** — see [LICENSE](LICENSE) and [NOTICE](NOTICE) for full terms and attribution requirements.

Copyright © 2026 **IHackPy**.

