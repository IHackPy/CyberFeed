# Weekly Threat Intelligence & Exposure Digest (2026-W51)

| Metadata | Value |
| :--- | :--- |
| **Report ID** | `CF-TI-2026-1214-WEEKLY` |
| **Classification** | `TLP:CLEAR` (Public Community Distribution) |
| **Date Issued** | `2026-12-14` |
| **Coverage Window** | Trailing 7 Days (`172` tracked advisories) |
| **Priority Breakdown** | Critical: `60` • High: `96` • CISA KEV: `18` |
| **Sources** | CISA KEV, NVD API v2.0, NIST, The Hacker News, BleepingComputer, Shodan Aggregate Telemetry |

---

## 1. Executive Summary

Over the trailing 7 days, CyberFeed analyzed **172** security advisories, highlighted by active exploitation campaigns targeting enterprise edge infrastructure—specifically the **Ivanti ITSM RCE Vulnerability** and **Cisco Secure Email Gateway** zero-days. Chief Information Security Officers (CISOs) and Security Operations Center (SOC) teams should immediately focus their remediation efforts on actively exploited vulnerabilities cataloged in the CISA KEV, unauthenticated remote code execution vectors, and unauthorized exposure of remote management and AI inference endpoints across the attack surface.

---

## 2. Priority Advisories

| Severity | CVE / Reference | Advisory Title | Domain | Remediation Priority |
| :--- | :--- | :--- | :--- | :--- |
| **Critical (KEV)** | `Advisory` | Ivanti ITSM RCE Vulnerability Under Active Exploitation | Vulnerabilities & Exploits | Apply the official patches provided by Ivanti immediately and inspect perimeter logs for exploitation attempts |
| **Critical (KEV)** | `Advisory` | Cisco Secure Email Gateway AsyncOS Zero-Day Under Attack | Vulnerabilities & Exploits | Apply the emergency firmware updates provided by Cisco immediately. |
| **Critical (KEV)** | `CVE-2026-142748` | Critical ASP.NET NemesIIS Flaw Under Active Exploitation | Vulnerabilities & Exploits | Apply emergency security patches for CVE-2026-142748 provided by Microsoft and monitor IIS logs for exploitati |
| **Critical (KEV)** | `Advisory` | Critical NemesIIS ASP.NET Flaw Actively Exploited in the Wild | Vulnerabilities & Exploits | Immediately apply Microsoft security patches released for the NemesIIS vulnerability and review web server acc |
| **Critical (KEV)** | `CVE-2026-140097` | Vite Flaw Exploited to Deploy Havoc C2 Shellcode in Battery Data | Threat Actors & TTPs (MITRE ATT&CK) | Update Vite to the latest patched version and audit development systems for unauthorized shellcode loaders. |
| **Critical (KEV)** | `Advisory` | Mitel Updates Hardening Script for Actively Exploited Flaws | Vulnerabilities & Exploits | Deploy the latest Mitel hardening script and restrict access from untrusted networks. |
| **Critical (KEV)** | `CVE-2026-23871` | Meta WhatsApp Input Validation IP Leak | Endpoint & Network | Update WhatsApp to the latest version across all mobile endpoints. |
| **Critical (KEV)** | `CVE-2026-52910` | Linux Kernel BPF Reuseport Use-After-Free | Endpoint & Network | Update the Linux kernel package to the latest patched version. |

---

## 3. Global Internet Exposure Snapshot

| Port / Service | Global Exposed Hosts | Top Countries | Security Guidance |
| :--- | :---: | :--- | :--- |
| `Port 22` (SSH) | `19,291,326` | US (5,771,871), DE (2,118,593), CN (1,453,513) | Verify TLS, auth, and patch posture |
| `Port 443` (HTTPS / Web) | `61,635,173` | US (19,850,693), CN (8,492,812), DE (4,638,037) | Verify TLS, auth, and patch posture |
| `Port 445` (SMB) | `981,311` | US (171,835), PK (131,286), DE (56,158) | Restrict from public WAN; enforce VPN/VPC isolation |
| `Port 3389` (RDP) | `2,492,258` | CN (758,732), US (446,441), SG (215,629) | Restrict from public WAN; enforce VPN/VPC isolation |
| `Port 6379` (Redis) | `1,171,426` | US (613,336), CN (292,782), SG (88,614) | Restrict from public WAN; enforce VPN/VPC isolation |
| `Port 8080` (HTTP Proxy / Admin) | `5,934,692` | US (1,865,689), KR (721,815), CN (586,795) | Verify TLS, auth, and patch posture |
| `Port 11434` (Ollama AI API) | `215,538` | US (43,339), SG (43,183), IL (36,257) | Restrict from public WAN; enforce VPN/VPC isolation |
| `Port 27017` (MongoDB) | `546,254` | CN (213,074), US (98,675), SG (47,409) | Restrict from public WAN; enforce VPN/VPC isolation |

---

## 4. Recommended Defensive Actions

1. **Prioritize Vulnerability Remediation:** Immediately triage and apply patches for all actively exploited **CISA KEV** entries and **Critical/High** network-accessible CVEs, with specific emphasis on perimeter edge devices and web application frameworks.
2. **Harden External Attack Surface:** Conduct continuous automated and manual discovery across organizational domains, IP ranges, and cloud ASNs to identify and remediate exposed administrative, database, and emerging infrastructure endpoints—specifically restricting access to ports `3389`, `445`, `6379`, `27017`, and AI inference interfaces like `11434`.
3. **Strengthen Identity and Access Controls:** Enforce mandatory Multi-Factor Authentication (MFA), strict least-privilege Identity and Access Management (IAM) policies, and rigorous egress filtering across all cloud-native architectures and AI/agentic workloads to limit lateral movement and credential abuse.

---

## 5. References

- **Interactive Threat Brain Map & Exposure Explorer:** https://ihackpy.github.io/CyberFeed/
