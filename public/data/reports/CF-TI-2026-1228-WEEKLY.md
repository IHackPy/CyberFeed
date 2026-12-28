# Weekly Threat Intelligence, CVE, Policy & Remediation Report (2026-W53)

| Metadata | Value |
| :--- | :--- |
| **Report ID** | `CF-TI-2026-1228-WEEKLY` |
| **Classification** | `TLP:CLEAR` (Public Community Distribution) |
| **Date Issued** | `2026-12-28` |
| **Coverage Window** | Trailing 7 Days (`126` total advisories • `69` CVEs • `4` Policy/GRC updates) |
| **Severity Breakdown** | Critical: `42` • High: `61` • Medium: `20` • Info: `3` • CISA KEV: `5` |
| **Sources** | CISA KEV, NVD API v2.0, NIST, The Hacker News, BleepingComputer, Shodan Aggregate Telemetry |

---

## 1. Executive Summary

This TLP:CLEAR Weekly Threat Intelligence Report tracks 126 advisories covering 69 distinct CVEs, categorized as 42 critical, 61 high, and 5 added to the CISA KEV. Notable CISA KEV additions feature an actively exploited Apple iOS zero-day alongside vulnerabilities in Quantum CatDV Server and Six Apart Movable Type. Additionally, four policy and GRC updates highlight the SeaweedFS S3 retention authorization bypass, vendor data breaches at Coinbase and Rogers Communications, and Australian agencies pausing online services over the holidays. SOC teams and CISOs should review these metrics and threat additions to prioritize mitigation efforts accordingly.

---

## 2. 7-Day Domain & Telemetry Breakdown

| Security Domain | Advisories | Critical | High | Medium / Info | Tracked CVEs |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Vulnerabilities & Exploits** | `68` | `30` | `24` | `14` | `58` |
| **Cloud & SaaS Security** | `21` | `0` | `17` | `4` | `5` |
| **Threat Actors & TTPs (MITRE ATT&CK)** | `17` | `6` | `10` | `1` | `0` |
| **Endpoint & Network** | `10` | `2` | `7` | `1` | `4` |
| **AI & Agentic Security** | `9` | `4` | `3` | `2` | `2` |
| **GRC & Regulatory Compliance** | `1` | `0` | `0` | `1` | `0` |

---

## 3. Priority CISA KEV & Critical Vulnerabilities (42 Advisories)

| Severity | Reference / CVE | CVSS | Advisory Title | Affected Tech | Remediation |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **Critical (KEV)** | `CVE-2026-145459` | `7.0` | Apple Patches Actively Exploited iOS Zero-Day | iOS, iPadOS | Update iPhone and iPad devices immediately to the latest iOS and iPadOS versions provided by Apple. |
| **Critical (KEV)** | `CVE-2026-156442` | `N/A` | CVE-2026-156442: Quantum CatDV Server SQL Injection Vulnerability | CatDV Server | Apply vendor-supplied patches and follow CISA BOD 26-04 guidelines for remediation and forensics triage. |
| **Critical (KEV)** | `CVE-2026-156441` | `N/A` | CVE-2026-156441: Quantum CatDV Server Missing Authentication | CatDV Server | Apply vendor patches immediately and conduct forensic audits for unauthorized account creation. |
| **Critical (KEV)** | `CVE-2026-125615` | `N/A` | CVE-2026-125615: Six Apart Movable Type OS Command Injection | Movable Type | Update Movable Type immediately in accordance with vendor guidance and CISA BOD 26-04 directives. |
| **Critical (KEV)** | `CVE-2026-144980` | `N/A` | CVE-2026-144980: Six Apart Movable Type Information Disclosure | Movable Type | Apply vendor security updates promptly. |
| **Critical** | `Advisory` | `9.8` | Zero-Click RCE Chain Discovered in Google Messages RCS | Google Messages on Android | Update Google Messages to the latest available version through the Google Play Store. |
| **Critical** | `CVE-2026-133008` | `9.8` | CVE-2026-133008: Yordam Medya Arşiv Unrestricted File Upload RCE | Yordam Medya Arşiv Yönetim Otomasyonu < V.2.1.3 | Upgrade Yordam Medya Arşiv Yönetim Otomasyonu to version V.2.1.3 or higher. |
| **Critical** | `Advisory` | `9.8` | Adminer Critical Pre-Auth RCE Flaw in PostgreSQL Code | Adminer < 6.3.4, Adminer Official Docker Image | Upgrade Adminer to version 6.3.4 or later immediately and rebuild containerized deployments using updated base images. |
| **Critical** | `CVE-2026-160191` | `9.8` | CVE-2026-160191: Hard-Coded Cryptographic Key in Apinizer API GW | Apinizer API GW < 2027.01.02 | Upgrade Apinizer API GW to version 2027.01.02 or later. |
| **Critical** | `Advisory` | `9.8` | Halo Takes Hosted PSA Offline Due to Public No-Login RCE Exploit | HaloPSA hosted platform | Take affected systems offline immediately, apply emergency updates provided by Halo, and review access logs for signs of unauthorized exploitation. |
| **Critical** | `CVE-2026-160190` | `9.4` | CVE-2026-160190: Missing Authentication in Apinizer API GW | Apinizer API GW < 2027.01.02 | Update Apinizer API GW to version 2027.01.02 or higher. |
| **Critical** | `CVE-2026-160205` | `9.3` | CVE-2026-160205: Code Injection in dots.ocr Gradio Demo | dots.ocr through commit 36d7248 | Apply the latest vendor patch or restrict network access to the Gradio demo interface. |
| **Critical** | `CVE-2026-160222` | `9.3` | CVE-2026-160222: Eval Injection Vulnerability in Kotori | Kotori <= 0.29.1 | Upgrade Kotori to a patched version beyond 0.29.1. |
| **Critical** | `CVE-2026-160176` | `9.3` | D-Link DCS-6501LH mydlink_set_hostname OS Command Injection | D-Link DCS-6501LH 3.03.02 | Apply official vendor firmware updates immediately or restrict network accessibility to trusted management zones. |
| **Critical** | `CVE-2026-160180` | `9.3` | Linksys E5600 mod_session Improper Authentication Vulnerability | Linksys E5600 1.1.0.26 | Upgrade to the latest firmware provided by Linksys or disable remote administration interfaces. |
| **Critical** | `CVE-2026-160551` | `9.3` | SadFile Authentication Bypass via Execution After Redirect | SadFile through 2.0 | Apply vendor-supplied patches or upgrade SadFile beyond vulnerable versions. |
| **Critical** | `CVE-2026-160555` | `9.3` | brook-web AddPort OS Command Injection | brook-web through 1.1 | Upgrade brook-web to a patched version and avoid exposing admin panels to untrusted networks. |
| **Critical** | `CVE-2026-160567` | `9.3` | OpenCOOP opencode-plugin Missing Authentication on MCP Endpoint | OpenCOOP opencode-plugin < 1.15.0 | Upgrade OpenCOOP opencode-plugin to version 1.15.0 or later and ensure strict network binding controls. |
| **Critical** | `CVE-2026-123821` | `9.2` | CVE-2026-123821: DRIMO CMS Hardcoded Credential Backdoor | DRIMO CMS (EOL) | Discontinue use of DRIMO CMS immediately as the product is in End-of-Life status and will not receive security fixes. |
| **Critical** | `CVE-2026-159278` | `9.2` | PlaywrightCapture Local File Access & SSRF via Window Open | PlaywrightCapture | Update PlaywrightCapture and Lookyloo deployments to versions that enforce route handlers at the browser context level rather than individual pages. |
| **Critical** | `CVE-2026-107101` | `9.2` | Critical Trellix HX Vulnerabilities Under Active Exploitation | Trellix HX appliances | Apply vendor patches immediately and isolate exposed Trellix HX management interfaces from the public internet. |
| **Critical** | `CVE-2026-155576` | `9.2` | Joomla JoomCCK Unauthenticated Remote Code Execution | JoomCCK 1.0-6.4.8 | Upgrade the JoomCCK extension to version 6.4.9 or later to properly validate source paths and file extensions. |
| **Critical** | `CVE-2026-160189` | `9.1` | CVE-2026-160189: Crypto Signature Verification Flaw in Apinizer API GW | Apinizer API GW < 2027.01.02 | Upgrade Apinizer API GW to version 2027.01.02 or newer. |
| **Critical** | `CVE-2023-54430` | `9.1` | CVE-2023-54430: TLS Validation Bypass in eventsource | eventsource 1.0.0 through 2.x | Upgrade eventsource to version 3.0.0 or later. |
| **Critical** | `CVE-2026-160212` | `9.1` | CVE-2026-160212: Certificate Validation Bypass in MySqlConnector | MySqlConnector 2.4.0 to 3.1.0 | Upgrade MySqlConnector to version 3.1.0 or higher. |
| **Critical** | `Advisory` | `N/A` | Chinese-Linked ARTEX Framework Targets US Chipmakers and Agencies | Semiconductor infrastructure, Federal networks | Harden perimeter defenses, enforce continuous endpoint detection and response (EDR), and hunt for anomalous inter-process communications. |
| **Critical** | `Advisory` | `N/A` | ServiceNow AI Platform Zero-Day Exploited in the Wild | ServiceNow AI Platform | Apply the latest security patches and updates provided by ServiceNow immediately. Review audit logs for suspicious API requests targeting AI platform components and restrict external access where possible. |
| **Critical** | `Advisory` | `N/A` | Grafana SQL Expressions RCE Vulnerability | Grafana | Update Grafana installations immediately to the latest patched version provided by Grafana Labs. |
| **Critical** | `CVE-2026-155101` | `N/A` | Critical MongoDB Ops Manager Password Reset Vulnerability | MongoDB Ops Manager | Disable self-registration in MongoDB Ops Manager and apply the latest vendor patches immediately. |
| **Critical** | `Advisory` | `N/A` | Critical MongoDB Ops Manager Flaw Allows Password Resets | MongoDB Ops Manager | Upgrade MongoDB Ops Manager to the latest patched version immediately and review administrative audit logs for unauthorized account changes. |
| **Critical** | `Advisory` | `N/A` | PaperCut NG and MF Servers Targeted in AI-Assisted Attacks | PaperCut NG, PaperCut MF | Apply available security updates immediately and ensure print servers are not directly exposed to the public internet without a VPN or firewall restriction. |
| **Critical** | `Advisory` | `N/A` | PaperCut Warns of Zero-Day Exploits on NG/MF Servers | PaperCut NG, PaperCut MF | Restrict internet exposure of PaperCut NG and MF servers, and apply patches or vendor-provided mitigations immediately upon release. |
| **Critical** | `Advisory` | `N/A` | Singapore Healthcare Data Breach Impacts 1.1 Million People | Healthcare database systems | Notify affected individuals, conduct a comprehensive forensic investigation, and enhance monitoring on core health data repositories. |
| **Critical** | `Advisory` | `N/A` | Linux Backdoor Discovered in Debian/Ubuntu Anacron Package | anacron 2.3-46 through 2.3-53 | Update anacron packages immediately to patched vendor versions and review system logs for indicators of unauthorized root execution. |
| **Critical** | `CVE-2026-114015` | `N/A` | iOS AirDrop Certificate Flaw Enables Auto-Open PDFs | iOS < 27.3.1 | Update Apple iOS devices to version 27.3.1 or later immediately. |
| **Critical** | `Advisory` | `N/A` | Lazarus Group Deploys Rewritten BLINDINGCAN Backdoor | Google Chrome, Microsoft Edge | Deploy enhanced endpoint detection capabilities, monitor for anomalous outbound X25519 key exchanges, and enforce robust multi-factor authentication. |
| **Critical** | `Advisory` | `N/A` | Year-Old Anacron Backdoor Discovered in Debian, Ubuntu, and Kali | Debian Anacron, Ubuntu Anacron, Kali Linux Anacron | Update package management lists and apply official security patches for Anacron across all affected Linux distributions. |
| **Critical** | `Advisory` | `N/A` | WebRTC Skimmer Compromises 32,000+ Supré Customer Cards | Checkout Page WebRTC Skimmer | Review website supply chain integrity, monitor third-party scripts, and notify affected customers to safeguard their payment cards. |
| **Critical** | `Advisory` | `N/A` | Coinbase Confirms Christmas Day Platform Exploit and $80M Theft | Coinbase Exchange Platform | Investigate transaction pathways, patch the exploited platform vulnerability, and enhance monitoring of hot wallet outflows. |
| **Critical** | `Advisory` | `N/A` | Orlando Health Confirms Outage Caused by AI-Powered ARTEX Attack | Healthcare IT Systems | Execute incident response playbooks, isolate compromised hospital systems, and restore from verified offline backups. |
| **Critical** | `Advisory` | `N/A` | Critical Apache ActiveMQ WebSocket RCE Vulnerability | Apache ActiveMQ Classic < 5.19.13, < 6.4.1 | Update Apache ActiveMQ to versions 5.19.13 or 6.4.1, and disable unused WebSocket connectors as a temporary mitigation. |
| **Critical** | `Advisory` | `N/A` | Critical Cacti Authentication Bypass in Nginx/PHP-FPM Setups | Cacti 1.2.0 - 1.2.31 | Upgrade Cacti to versions addressing the flaw and review Nginx/PHP-FPM configuration settings to ensure proper file verification. |

---

## 4. Complete Weekly CVE Register (69 CVE Advisories / 69 CVEs)

| CVE ID(s) | Severity | CVSS | Vulnerability Title | Affected Tech | Mapped Controls | Remediation |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| `CVE-2026-145459` | **Critical (KEV)** | `7.0` | Apple Patches Actively Exploited iOS Zero-Day | iOS, iPadOS | NIST CSF 2.0 PR.PT-01 | Update iPhone and iPad devices immediately to the latest iOS and iPadOS versions provided by Apple. |
| `CVE-2026-156442` | **Critical (KEV)** | `N/A` | CVE-2026-156442: Quantum CatDV Server SQL Injection Vulnerability | CatDV Server | NIST CSF 2.0 PR.DS-01, ISO 27001:2022 A.14.1.2 | Apply vendor-supplied patches and follow CISA BOD 26-04 guidelines for remediation and forensics triage. |
| `CVE-2026-156441` | **Critical (KEV)** | `N/A` | CVE-2026-156441: Quantum CatDV Server Missing Authentication | CatDV Server | NIST CSF 2.0 PR.AA-01, ISO 27001:2022 A.9.2.1 | Apply vendor patches immediately and conduct forensic audits for unauthorized account creation. |
| `CVE-2026-125615` | **Critical (KEV)** | `N/A` | CVE-2026-125615: Six Apart Movable Type OS Command Injection | Movable Type | NIST CSF 2.0 PR.PT-01, ISO 27001:2022 A.12.6.1 | Update Movable Type immediately in accordance with vendor guidance and CISA BOD 26-04 directives. |
| `CVE-2026-144980` | **Critical (KEV)** | `N/A` | CVE-2026-144980: Six Apart Movable Type Information Disclosure | Movable Type | NIST CSF 2.0 PR.DS-01 | Apply vendor security updates promptly. |
| `CVE-2026-133008` | **Critical** | `9.8` | CVE-2026-133008: Yordam Medya Arşiv Unrestricted File Upload RCE | Yordam Medya Arşiv Yönetim Otomasyonu < V.2.1.3 | OWASP A03:2021, NIST CSF 2.0 PR.PT-01 | Upgrade Yordam Medya Arşiv Yönetim Otomasyonu to version V.2.1.3 or higher. |
| `CVE-2026-160191` | **Critical** | `9.8` | CVE-2026-160191: Hard-Coded Cryptographic Key in Apinizer API GW | Apinizer API GW < 2027.01.02 | NIST CSF 2.0 PR.DS-01, ISO 27001:2022 A.8.24 | Upgrade Apinizer API GW to version 2027.01.02 or later. |
| `CVE-2026-160190` | **Critical** | `9.4` | CVE-2026-160190: Missing Authentication in Apinizer API GW | Apinizer API GW < 2027.01.02 | NIST CSF 2.0 PR.AA-01, ISO 27001:2022 A.9.4.2 | Update Apinizer API GW to version 2027.01.02 or higher. |
| `CVE-2026-160205` | **Critical** | `9.3` | CVE-2026-160205: Code Injection in dots.ocr Gradio Demo | dots.ocr through commit 36d7248 | OWASP LLM Top 10 LLM02:2025, NIST AI RMF MANAGE-2.4 | Apply the latest vendor patch or restrict network access to the Gradio demo interface. |
| `CVE-2026-160222` | **Critical** | `9.3` | CVE-2026-160222: Eval Injection Vulnerability in Kotori | Kotori <= 0.29.1 | NIST CSF 2.0 PR.DS-05, ISO 27001:2022 A.14.2.5 | Upgrade Kotori to a patched version beyond 0.29.1. |
| `CVE-2026-160176` | **Critical** | `9.3` | D-Link DCS-6501LH mydlink_set_hostname OS Command Injection | D-Link DCS-6501LH 3.03.02 | NIST CSF 2.0 PR.DS-01, ISO 27001:2022 A.8.8 | Apply official vendor firmware updates immediately or restrict network accessibility to trusted management zones. |
| `CVE-2026-160180` | **Critical** | `9.3` | Linksys E5600 mod_session Improper Authentication Vulnerability | Linksys E5600 1.1.0.26 | NIST CSF 2.0 PR.AA-01, ISO 27001:2022 A.9.1 | Upgrade to the latest firmware provided by Linksys or disable remote administration interfaces. |
| `CVE-2026-160551` | **Critical** | `9.3` | SadFile Authentication Bypass via Execution After Redirect | SadFile through 2.0 | OWASP A07:2021, NIST CSF 2.0 PR.AA-05 | Apply vendor-supplied patches or upgrade SadFile beyond vulnerable versions. |
| `CVE-2026-160555` | **Critical** | `9.3` | brook-web AddPort OS Command Injection | brook-web through 1.1 | OWASP A03:2021, NIST CSF 2.0 PR.DS-01 | Upgrade brook-web to a patched version and avoid exposing admin panels to untrusted networks. |
| `CVE-2026-160567` | **Critical** | `9.3` | OpenCOOP opencode-plugin Missing Authentication on MCP Endpoint | OpenCOOP opencode-plugin < 1.15.0 | OWASP LLM Top 10 LLM02:2025, NIST CSF 2.0 PR.AA-01 | Upgrade OpenCOOP opencode-plugin to version 1.15.0 or later and ensure strict network binding controls. |
| `CVE-2026-123821` | **Critical** | `9.2` | CVE-2026-123821: DRIMO CMS Hardcoded Credential Backdoor | DRIMO CMS (EOL) | NIST CSF 2.0 PR.AA-01 | Discontinue use of DRIMO CMS immediately as the product is in End-of-Life status and will not receive security fixes. |
| `CVE-2026-159278` | **Critical** | `9.2` | PlaywrightCapture Local File Access & SSRF via Window Open | PlaywrightCapture | NIST CSF 2.0 PR.DS-01, OWASP A01:2021 | Update PlaywrightCapture and Lookyloo deployments to versions that enforce route handlers at the browser context level rather than individual pages. |
| `CVE-2026-107101` | **Critical** | `9.2` | Critical Trellix HX Vulnerabilities Under Active Exploitation | Trellix HX appliances | NIST CSF 2.0 PR.PT-01, ISO 27001:2022 A.8.8 | Apply vendor patches immediately and isolate exposed Trellix HX management interfaces from the public internet. |
| `CVE-2026-155576` | **Critical** | `9.2` | Joomla JoomCCK Unauthenticated Remote Code Execution | JoomCCK 1.0-6.4.8 | OWASP A03:2021, NIST CSF 2.0 PR.PT-01 | Upgrade the JoomCCK extension to version 6.4.9 or later to properly validate source paths and file extensions. |
| `CVE-2026-160189` | **Critical** | `9.1` | CVE-2026-160189: Crypto Signature Verification Flaw in Apinizer API GW | Apinizer API GW < 2027.01.02 | ISO 27001:2022 A.8.24 | Upgrade Apinizer API GW to version 2027.01.02 or newer. |
| `CVE-2023-54430` | **Critical** | `9.1` | CVE-2023-54430: TLS Validation Bypass in eventsource | eventsource 1.0.0 through 2.x | NIST CSF 2.0 PR.DS-02, ISO 27001:2022 A.13.1.1 | Upgrade eventsource to version 3.0.0 or later. |
| `CVE-2026-160212` | **Critical** | `9.1` | CVE-2026-160212: Certificate Validation Bypass in MySqlConnector | MySqlConnector 2.4.0 to 3.1.0 | NIST CSF 2.0 PR.DS-02 | Upgrade MySqlConnector to version 3.1.0 or higher. |
| `CVE-2026-155101` | **Critical** | `N/A` | Critical MongoDB Ops Manager Password Reset Vulnerability | MongoDB Ops Manager | NIST CSF 2.0 PR.AC-04 | Disable self-registration in MongoDB Ops Manager and apply the latest vendor patches immediately. |
| `CVE-2026-114015` | **Critical** | `N/A` | iOS AirDrop Certificate Flaw Enables Auto-Open PDFs | iOS < 27.3.1 | NIST CSF 2.0 PR.DS-01, ISO 27001:2022 A.12.6.1 | Update Apple iOS devices to version 27.3.1 or later immediately. |
| `CVE-2026-159023` | **High** | `8.8` | CVE-2026-159023: CSRF in Order Limit for WooCommerce Plugin | Order Limit for WooCommerce < 4.0.2 | OWASP A01:2021 | Update Order Limit for WooCommerce to version 4.0.2 or later. |
| `CVE-2026-152341` | **High** | `8.8` | CVE-2026-152341: CSRF in ThemeGrill Masteriyo LMS Plugin | Masteriyo LMS < 3.5.3 | OWASP A01:2021 | Upgrade Masteriyo LMS to version 3.5.3 or later. |
| `CVE-2026-158772` | **High** | `8.8` | CVE-2026-158772: Object Injection in Text To Speech TTS Plugin | Text To Speech TTS Accessibility < 2.4.5 | OWASP A08:2021 | Update the Text To Speech TTS Accessibility plugin to version 2.4.5 or higher. |
| `CVE-2026-159325` | **High** | `8.8` | CVE-2026-159325: CSRF in Smart Admin Assistant Plugin | Smart Admin Assistant < 2.4.6 | OWASP A01:2021 | Update Smart Admin Assistant to version 2.4.6 or later. |
| `CVE-2026-160553` | **High** | `8.8` | Gossa enforcePath Path Equivalence Hidden-File Bypass | Gossa through 1.1.2 | OWASP A01:2021, NIST CSF 2.0 PR.PT-01 | Update Gossa to a fixed release and restrict untrusted web access. |
| `CVE-2026-160556` | **High** | `8.8` | omxremote httpRemoveFile Path Traversal Vulnerability | omxremote through 0.2.0 | OWASP A01:2021, NIST CSF 2.0 PR.DS-01 | Apply available software patches or restrict network exposure for omxremote instances. |
| `CVE-2026-123822` | **High** | `8.7` | CVE-2026-123822: DRIMO CMS Error-Based SQL Injection | DRIMO CMS (EOL) | OWASP A03:2021 | Migrate away from DRIMO CMS to a supported platform since the software is unsupported. |
| `CVE-2026-158714` | **High** | `8.7` | CVE-2026-158714: Magic Sandbox Authorization Bypass RCE | Magic < 24.5.15 | NIST CSF 2.0 PR.AC-04 | Upgrade Magic to version 24.5.15 or later. |
| `CVE-2026-94234` | **High** | `8.7` | EMMA APP Authentication Bypass Vulnerability | EMMA APP | NIST CSF 2.0 PR.AA-01 | Apply official vendor patches or updates for the EMMA APP to remediate the authentication bypass flaw. |
| `CVE-2022-51037` | **High** | `8.7` | node-fetch Uncaught Exception Denial of Service | node-fetch 3.0.0-3.3.2, 4.0.0-beta.1-4.0.0-beta.4 | NIST CSF 2.0 PR.DS-02 | Upgrade node-fetch to patched versions where redirect handling exceptions are appropriately caught. |
| `CVE-2023-54429` | **High** | `8.7` | http-proxy Uncaught Exception Denial of Service | http-proxy 0.5.10 to 1.18.1 | NIST CSF 2.0 PR.DS-02 | Upgrade http-proxy to a secure version that properly handles invalid trailer header exceptions. |
| `CVE-2026-156663` | **High** | `8.7` | CVE-2026-156663: Input Validation Panic in go-parsesyslog | go-parsesyslog 0.3.0 - 0.3.1 | NIST CSF 2.0 PR.PT-01 | Upgrade go-parsesyslog to version 0.3.2 or later. |
| `CVE-2023-54431` | **High** | `8.7` | Spug do_upload OS Command Injection Vulnerability | Spug through 4.1.2 | OWASP A03:2021, NIST CSF 2.0 PR.PT-01 | Upgrade Spug to a patched version and audit privileged user accounts. |
| `CVE-2026-160550` | **High** | `8.7` | Conquest DICOM Server Ladle Webserver Path Traversal | Conquest DICOM Server < 1.5.0h | OWASP A01:2021, ISO 27001:2022 A.13.1 | Upgrade Conquest DICOM Server to version 1.5.0h or later. |
| `CVE-2026-160552` | **High** | `8.7` | canSnippet tags.php SQL Injection Vulnerability | canSnippet through 2.0.0 | OWASP A03:2021, NIST CSF 2.0 PR.DS-01 | Apply vendor patches or implement strict input sanitization on all database query parameters. |
| `CVE-2026-160554` | **High** | `8.7` | ZanborPanel callback_zarinpal.php SQL Injection | ZanborPanel through 2.5 | OWASP A03:2021, NIST CSF 2.0 PR.DS-01 | Update ZanborPanel to the latest secure version or patch the database query handling logic. |
| `CVE-2026-160558` | **High** | `8.7` | OSHMI proxy.php Validate-Before-Canonicalize Local File Read | OSHMI through 6.32 | OWASP A01:2021, NIST CSF 2.0 PR.DS-01 | Apply software updates from OSHMI and review proxy handling scripts. |
| `CVE-2026-156462` | **High** | `8.6` | CVE-2026-156462: Apache APISIX Ingress Controller Webhook Auth Bypass | Apache APISIX Ingress Controller 2.1.0-2.2.0 | NIST CSF 2.0 PR.AC-05, ISO 27001:2022 A.13.1.1 | Upgrade to Apache APISIX Ingress Controller version 2.3.0 or restrict internal webhook network access using Kubernetes NetworkPolicies. |
| `CVE-2026-156463` | **High** | `8.5` | CVE-2026-156463: Apache APISIX Ingress Controller Secret Injection | Apache APISIX Ingress Controller 2.0.0-2.2.0 | NIST CSF 2.0 PR.AA-05 | Upgrade Apache APISIX Ingress Controller to version 2.3.0. |
| `CVE-2026-160591` | **High** | `8.5` | Vim RCE Flaw CVE-2026-160591 Executes Commands via Text Files | Vim < 9.2.1608 | NIST CSF 2.0 PR.PT-01, ISO 27001:2022 A.8.8 | Update Vim to patch version 9.2.1608 or later, and exercise caution when opening untrusted text files in terminal environments. |
| `CVE-2026-126058` | **High** | `8.3` | CVE-2026-126058: GCP Managed Service for Apache Spark Authorization Bypass | Google Cloud Managed Service for Apache Spark | NIST CSF 2.0 PR.AA-01, ISO 27001:2022 A.9.1.1 | Ensure custom IAM roles include the dataproc.sessionTemplates.get permission and rotate any sensitive credentials previously stored in template properties. |
| `CVE-2026-133614` | **High** | `8.2` | CVE-2026-133614: Yordam Medya Arşiv Missing Authentication Flaw | Yordam Medya Arşiv Yönetim Otomasyonu < V.2.1.3 | NIST CSF 2.0 PR.AA-01 | Update to version V.2.1.3 or later. |
| `CVE-2026-149298` | **High** | `8.2` | Foxit Admin Console Cross-Tenant Message Bus Access | Foxit Admin Console Cloud | ISO 27001:2022 A.9.4.1, NIST CSF 2.0 PR.AC-01 | Apply vendor-supplied patches and tenant access controls to the Foxit Admin Console cloud messaging infrastructure. |
| `CVE-2026-159327` | **High** | `7.8` | Pandora Malware Analysis Framework Path Traversal | pandora malware analysis framework | OWASP A04:2021, NIST CSF 2.0 PR.DS-05 | Update the Pandora framework to use sanitized paths consistently across all archive extraction and tracking routines. |
| `CVE-2026-159543` | **High** | `7.7` | D-Link DIR-1260 anweb Uncontrolled Recursion Vulnerability | D-Link DIR-1260 4.0.1 | NIST CSF 2.0 PR.PT-01 | Apply vendor-supplied firmware updates or restrict network access to the management interface. |
| `CVE-2026-159545` | **High** | `7.7` | D-Link DIR-X3000Z BusyBox Algorithmic Complexity Flaw | D-Link DIR-X3000Z 1.0.3.250716 | NIST CSF 2.0 PR.PT-01 | Apply the latest firmware updates provided by D-Link. |
| `CVE-2026-159657` | **High** | `7.7` | OpenAirInterface oai-cn5g-smf Uncaught Exception Vulnerability | oai-cn5g-smf <= 2.2.2 | NIST CSF 2.0 PR.PT-01 | Update oai-cn5g-smf to a version beyond 2.2.2 or apply source patches addressing exception handling. |
| `CVE-2026-132852` | **High** | `7.5` | CVE-2026-132852: Yordam Medya Arşiv Path Traversal Vulnerability | Yordam Medya Arşiv Yönetim Otomasyonu < V.2.1.3 | OWASP A01:2021 | Upgrade to version V.2.1.3 or higher. |
| `CVE-2026-158644` | **High** | `7.5` | CVE-2026-158644: Crypto++ Elliptic Curve Infinite Loop DoS | Crypto++ <= 8.9.0 | NIST CSF 2.0 PR.DS-02 | Apply patches or updates for Crypto++ once released by maintainers. |
| `CVE-2026-133808` | **High** | `7.5` | Dell SupportAssist Hard-coded Cryptographic Key | Dell SupportAssist for Aluminium OS < 1.1.0 | ISO 27001:2022 A.8.24, NIST CSF 2.0 PR.DS-01 | Update Dell SupportAssist for Aluminium OS to version 1.1.0 or later. |
| `CVE-2026-158713` | **High** | `7.1` | CVE-2026-158713: SeaweedFS S3 Retention Authorization Bypass | SeaweedFS <= 4.59 | NIST CSF 2.0 PR.DS-01 | Upgrade SeaweedFS beyond version 4.59 and properly configure S3 Object Lock. |
| `CVE-2026-158715` | **Medium** | `6.9` | Dataverse Authorization Flaw in FileCardImage Endpoint | Dataverse prior to 6.13 | NIST CSF 2.0 PR.AC-01 | Upgrade Dataverse to version 6.13 or later to enforce proper authorization checks on the file card image endpoint. |
| `CVE-2026-159268` | **Medium** | `6.9` | Lookyloo Unbounded Redis Index Scan Denial of Service | Lookyloo < 1.43.3 | OWASP A04:2021, NIST CSF 2.0 PR.PT-01 | Upgrade Lookyloo to version 1.43.3 or higher to implement proper query pagination and rate limiting. |
| `CVE-2026-159276` | **Medium** | `6.9` | Lookyloo Anonymous SSRF via Pull Allow-List Bypass | Lookyloo pull feature | OWASP A10:2021, NIST CSF 2.0 PR.PT-05 | Update Lookyloo and ensure strict sanitization of URLs used in remote instance capture pulling. |
| `CVE-2026-159710` | **Medium** | `6.9` | MeshCentral Authorization Bypass in getNotes | MeshCentral < 1.3.3 | NIST CSF 2.0 PR.AA-05 | Upgrade MeshCentral to version 1.3.3 or later. |
| `CVE-2026-159658` | **Medium** | `6.9` | EMQX Neuron Missing Authentication in Management REST API | EMQX Neuron 2.13.0 - 2.15.0 | NIST CSF 2.0 PR.AA-01 | Apply available patches or restrict network access to the EMQX Neuron Management REST API. |
| `CVE-2026-159660` | **Medium** | `6.9` | COROS APEX 2 Pro Out-of-Bounds Write Vulnerability | COROS APEX 2 Pro <= 3.1808.0 | NIST CSF 2.0 PR.DS-01 | Upgrade COROS APEX 2 Pro firmware to version 3.2008.0 or later. |
| `CVE-2026-159661` | **Medium** | `6.9` | COROS APEX 2 Pro Stack-Based Buffer Overflow | COROS APEX 2 Pro <= 3.1808.0 | NIST CSF 2.0 PR.DS-01 | Upgrade firmware to version 3.2008.0 or later. |
| `CVE-2026-152551` | **Medium** | `6.5` | WP Store Locator Stored Cross-Site Scripting | WP Store Locator < 3.1.3 | OWASP A03:2021, NIST CSF 2.0 PR.DS-01 | Upgrade WP Store Locator to version 3.1.3 or higher. |
| `CVE-2026-152552` | **Medium** | `6.5` | WP Store Locator Stored XSS Vulnerability | WP Store Locator < 3.1.3 | OWASP A03:2021, NIST CSF 2.0 PR.DS-01 | Upgrade WP Store Locator to version 3.1.3 or later. |
| `CVE-2026-158677` | **Medium** | `6.5` | Cozy Blocks Stored Cross-Site Scripting | Cozy Blocks < 2.2.35 | OWASP A03:2021 | Update Cozy Blocks to version 2.2.35 or later. |
| `CVE-2026-159112` | **Medium** | `6.5` | WordPress Portfolio Plugin Stored XSS | Portfolio - WordPress Portfolio Plugin < 4.0.1 | OWASP A03:2021 | Update the Portfolio plugin to version 4.0.1 or later. |
| `CVE-2026-159306` | **Medium** | `6.5` | BerqWP Stored Cross-Site Scripting Vulnerability | BerqWP < 5.0.8 | OWASP A03:2021 | Update BerqWP to version 5.0.8 or later. |
| `CVE-2026-159312` | **Medium** | `6.5` | SureDash Stored Cross-Site Scripting Vulnerability | SureDash < 1.13.7 | OWASP Top 10 A03:2021 | Update SureDash to version 1.13.7 or higher. |
| `CVE-2026-159668` | **Medium** | `6.5` | Podlove Podcast Publisher Stored XSS Vulnerability | Podlove Podcast Publisher < 4.5.11 | OWASP Top 10 A03:2021 | Update Podlove Podcast Publisher to version 4.5.11 or later. |

---

## 5. Policy, Governance & Compliance Updates (4 Advisories)

| Date | Severity | Policy / Regulatory Update | Summary & Action Required |
| :--- | :--- | :--- | :--- |
| `2026-12-23` | **High** | CVE-2026-158713: SeaweedFS S3 Retention Authorization Bypass | SeaweedFS through 4.59 contains an authorization flaw in S3 object retention and legal hold handling. Authenticated users with bucket write access can delete versioned objects under COMPLIANCE retention if Object Lock is unconfigured. Remediation: Upgrade SeaweedFS beyond version 4.59 and properly configure S3 Object Lock. |
| `2026-12-21` | **High** | Coinbase Vendor Breach Exposes AU10TIX KYC Data | Cryptocurrency exchange Coinbase reported that identity verification vendor AU10TIX suffered a data breach, resulting in the theft of customer KYC verification records. The incident highlights supply chain vulnerabilities where third-party identity providers hold sensitive compliance data. Coinbase is notifying affected customers and monitoring exposure. Remediation: Conduct third-party security audits for vendors handling KYC records and implement rigorous vendor access reviews. |
| `2026-12-27` | **High** | Rogers Communications Warns of Customer Data Breach | Canadian telecommunications operator Rogers Communications issued a warning regarding a data breach after threat actors accessed an internal system containing customer data. The breach exposes subscriber information and emphasizes the necessity of strict internal network segmentation and identity governance. Investigations remain ongoing to assess the exact volume and sensitivity of stolen data. Remediation: Revoke compromised internal credentials, enforce multi-factor authentication across all administrative systems, and notify impacted subscribers according to regulatory guidelines. |
| `2026-12-23` | **Info** | Australian Agencies Pause Online Services Over Holidays | Multiple Australian federal agencies have taken online services offline temporarily as a holiday cybersecurity precaution against potential threat actor activity. This defensive posture aims to reduce the attack surface during periods of reduced monitoring capacity. Remediation: Ensure robust holiday monitoring rosters and incident response readiness for organizations operating critical infrastructure. |

### Top Mapped Compliance & Security Controls Triggered This Week

| Framework Control | Control Title | Weekly Advisories Mapped |
| :--- | :--- | :---: |
| `NIST CSF 2.0 PR.DS-01` | Data Security | `24` |
| `NIST CSF 2.0 PR.PT-01` | Protective Technology | `19` |
| `OWASP A03:2021` | Injection | `14` |
| `NIST CSF 2.0 PR.AA-01` | Identity Management, Authentication and Access Control | `10` |
| `OWASP A01:2021` | Broken Access Control | `9` |
| `ISO 27001:2022 A.8.8` | Management of Technical Vulnerabilities | `8` |
| `NIST CSF 2.0 PR.DS-02` | Data-in-Transit Protection | `8` |
| `NIST CSF 2.0 DE.CM-01` | Networks and physical environments are monitored | `6` |
| `NIST CSF 2.0 PR.DS-05` | Protections against Data Leaks | `5` |
| `ISO 27001:2022 A.12.6.1` | Management of technical vulnerabilities | `4` |

---

## 6. Threat Campaigns, AI, Cloud & Endpoint Advisories (54 Non-CVE Items)

| Date | Domain | Severity | Advisory Title | Remediation / Action |
| :--- | :--- | :--- | :--- | :--- |
| `2026-12-21` | Vulnerabilities & Exploits | **Critical** | Zero-Click RCE Chain Discovered in Google Messages RCS | Update Google Messages to the latest available version through the Google Play Store. |
| `2026-12-25` | Vulnerabilities & Exploits | **Critical** | Adminer Critical Pre-Auth RCE Flaw in PostgreSQL Code | Upgrade Adminer to version 6.3.4 or later immediately and rebuild containerized deployments using updated base images. |
| `2026-12-28` | Vulnerabilities & Exploits | **Critical** | Halo Takes Hosted PSA Offline Due to Public No-Login RCE Exploit | Take affected systems offline immediately, apply emergency updates provided by Halo, and review access logs for signs of unauthorized exploitation. |
| `2026-12-21` | Threat Actors & TTPs (MITRE ATT&CK) | **Critical** | Chinese-Linked ARTEX Framework Targets US Chipmakers and Agencies | Harden perimeter defenses, enforce continuous endpoint detection and response (EDR), and hunt for anomalous inter-process communications. |
| `2026-12-23` | AI & Agentic Security | **Critical** | ServiceNow AI Platform Zero-Day Exploited in the Wild | Apply the latest security patches and updates provided by ServiceNow immediately. Review audit logs for suspicious API requests targeting AI platform components and restrict external access where possible. |
| `2026-12-23` | Vulnerabilities & Exploits | **Critical** | Grafana SQL Expressions RCE Vulnerability | Update Grafana installations immediately to the latest patched version provided by Grafana Labs. |
| `2026-12-24` | Vulnerabilities & Exploits | **Critical** | Critical MongoDB Ops Manager Flaw Allows Password Resets | Upgrade MongoDB Ops Manager to the latest patched version immediately and review administrative audit logs for unauthorized account changes. |
| `2026-12-24` | Vulnerabilities & Exploits | **Critical** | PaperCut NG and MF Servers Targeted in AI-Assisted Attacks | Apply available security updates immediately and ensure print servers are not directly exposed to the public internet without a VPN or firewall restriction. |
| `2026-12-24` | Vulnerabilities & Exploits | **Critical** | PaperCut Warns of Zero-Day Exploits on NG/MF Servers | Restrict internet exposure of PaperCut NG and MF servers, and apply patches or vendor-provided mitigations immediately upon release. |
| `2026-12-24` | Threat Actors & TTPs (MITRE ATT&CK) | **Critical** | Singapore Healthcare Data Breach Impacts 1.1 Million People | Notify affected individuals, conduct a comprehensive forensic investigation, and enhance monitoring on core health data repositories. |
| `2026-12-25` | Threat Actors & TTPs (MITRE ATT&CK) | **Critical** | Linux Backdoor Discovered in Debian/Ubuntu Anacron Package | Update anacron packages immediately to patched vendor versions and review system logs for indicators of unauthorized root execution. |
| `2026-12-25` | Threat Actors & TTPs (MITRE ATT&CK) | **Critical** | Lazarus Group Deploys Rewritten BLINDINGCAN Backdoor | Deploy enhanced endpoint detection capabilities, monitor for anomalous outbound X25519 key exchanges, and enforce robust multi-factor authentication. |
| `2026-12-25` | Endpoint & Network | **Critical** | Year-Old Anacron Backdoor Discovered in Debian, Ubuntu, and Kali | Update package management lists and apply official security patches for Anacron across all affected Linux distributions. |
| `2026-12-26` | Threat Actors & TTPs (MITRE ATT&CK) | **Critical** | WebRTC Skimmer Compromises 32,000+ Supré Customer Cards | Review website supply chain integrity, monitor third-party scripts, and notify affected customers to safeguard their payment cards. |
| `2026-12-26` | Threat Actors & TTPs (MITRE ATT&CK) | **Critical** | Coinbase Confirms Christmas Day Platform Exploit and $80M Theft | Investigate transaction pathways, patch the exploited platform vulnerability, and enhance monitoring of hot wallet outflows. |
| `2026-12-26` | AI & Agentic Security | **Critical** | Orlando Health Confirms Outage Caused by AI-Powered ARTEX Attack | Execute incident response playbooks, isolate compromised hospital systems, and restore from verified offline backups. |
| `2026-12-28` | Vulnerabilities & Exploits | **Critical** | Critical Apache ActiveMQ WebSocket RCE Vulnerability | Update Apache ActiveMQ to versions 5.19.13 or 6.4.1, and disable unused WebSocket connectors as a temporary mitigation. |
| `2026-12-28` | Vulnerabilities & Exploits | **Critical** | Critical Cacti Authentication Bypass in Nginx/PHP-FPM Setups | Upgrade Cacti to versions addressing the flaw and review Nginx/PHP-FPM configuration settings to ensure proper file verification. |
| `2026-12-21` | Threat Actors & TTPs (MITRE ATT&CK) | **High** | LastPass Warns of Phishing Attacks Targeting Master Passwords | Enable phishing-resistant hardware-backed MFA (FIDO2/WebAuthn) and verify domain names before entering master credentials. |
| `2026-12-21` | Threat Actors & TTPs (MITRE ATT&CK) | **High** | Silver Fox Hackers Target Belarus with ValleyRAT via Telegram | Train employees to recognize social engineering tactics on messaging applications like Telegram and block known execution indicators for ValleyRAT. |
| `2026-12-21` | Threat Actors & TTPs (MITRE ATT&CK) | **High** | ShinyHunters Suspect Accused of Plotting Violence Against Researcher | Enhance personal security and operational security (OPSEC) measures for threat intelligence personnel investigating high-profile threat actors. |
| `2026-12-21` | Cloud & SaaS Security | **High** | Ivanti Suspends Cloud ITSM After Credential Theft | Revoke compromised sessions across M365 tenants, force password resets, and implement phishing-resistant multi-factor authentication. |
| `2026-12-21` | Cloud & SaaS Security | **High** | Yazio Data Breach Exposes 26.5 Million User Records | Audit data analytics storage buckets, enforce access controls, and notify impacted users to update passwords. |
| `2026-12-22` | Cloud & SaaS Security | **High** | ClickDimensions Offline Following Abuse of App Secrets | Disable affected application secrets, rotate all customer API tokens, and review tenant activity logs for unauthorized access. |
| `2026-12-22` | Threat Actors & TTPs (MITRE ATT&CK) | **High** | Microsoft Links Ivanti Credential Abuse to Storm-3429 | Audit Entra ID application registrations and service principals for unauthorized modifications, and rotate compromised credentials. |
| `2026-12-22` | Threat Actors & TTPs (MITRE ATT&CK) | **High** | U.S. Unseals ShinyHunters Indictment for Extortion and Hacks | Maintain robust data access controls, monitor for credential dumping, and verify third-party vendor security posture. |
| `2026-12-23` | Cloud & SaaS Security | **High** | Voya Financial Discloses Breach Impacting Financial Advisors | Strengthen portal access controls, implement robust multi-factor authentication, and monitor for unauthorized session activity. |
| `2026-12-23` | Endpoint & Network | **High** | DNSSEC Flaw Tricks Major Resolvers Into Forged Answers | Apply vendor-supplied patches for DNS resolvers to rectify DNSSEC validation logic errors. |
| `2026-12-23` | AI & Agentic Security | **High** | Eclypsium Warns of AI-Powered Attacks on Network Appliances | Promptly apply security patches to network appliances and monitor perimeter infrastructure for automated scanning and exploitation attempts. |
| `2026-12-23` | Threat Actors & TTPs (MITRE ATT&CK) | **High** | AI-Powered Threat Actor Compromises Software Download Sites | Exercise caution when downloading software from third-party sites, verify file checksums, and ensure endpoint protection solutions are active. |
| `2026-12-23` | Threat Actors & TTPs (MITRE ATT&CK) | **High** | WA Sync Malware Targets Corporate WhatsApp and Cloud Accounts | Monitor active web sessions, enforce multi-factor authentication across all enterprise portals, and deploy endpoint detection tools to catch infostealer activity. |
| `2026-12-23` | Cloud & SaaS Security | **High** | DigiCert and Barnes & Noble Compromised via Third-Party Scripts | Implement Subresource Integrity (SRI) and Content Security Policy (CSP) headers to monitor and restrict execution of external scripts. |
| `2026-12-23` | Cloud & SaaS Security | **High** | W3C Resets All Account Passwords Following Security Breach | Reset compromised credentials, review system logs for unauthorized access, and strengthen internal IAM policies. |
| `2026-12-24` | Endpoint & Network | **High** | Windows SMB Signing Flaw Defeats Session Protection | Apply upcoming security updates from Microsoft and enforce strict network segmentation and SMB encryption where available. |
| `2026-12-24` | AI & Agentic Security | **High** | Hugging Face Repositories Abused for AI Infrastructure Attacks | Scan imported models and pickle files using dedicated ML security tooling, avoid downloading unverified weights, and implement strict repository access reviews. |
| `2026-12-24` | Endpoint & Network | **High** | Microsoft Issues Mitigations for Unpatched Windows SMB Flaw | Apply Microsoft's recommended mitigations, disable SMBv1/v2 where applicable, and block SMB ports (TCP 445) at network perimeters. |
| `2026-12-24` | Cloud & SaaS Security | **High** | KFC Japan Data Breach Exposes 17.45 Million Customer Records | Audit third-party cloud vendor access controls, rotate compromised API keys, and notify impacted application users. |
| `2026-12-24` | Threat Actors & TTPs (MITRE ATT&CK) | **High** | ThreatsDay: Signal Tip Line Hijack and AI Model Repo Attacks | Review communications channels for unusual access patterns and monitor infrastructure for botnet communications. |
| `2026-12-24` | Threat Actors & TTPs (MITRE ATT&CK) | **High** | Card-Skimming Loaders Deployed Across 300+ Portals | Deploy Content Security Policy (CSP) headers, monitor third-party JavaScript scripts on checkout forms, and perform regular integrity checks. |
| `2026-12-25` | Cloud & SaaS Security | **High** | Eclipse Temurin Marketplace Listing Compromised via Leaked Key | Revoke compromised CI and marketplace signing keys, audit CI/CD pipeline access controls, and verify integrity of released binaries. |
| `2026-12-25` | Vulnerabilities & Exploits | **High** | wolfSSL Client Certificate Authentication Bypasses Discovered | Update wolfSSL to the latest patched version provided by the vendor to eliminate certificate validation bypasses. |
| `2026-12-25` | Cloud & SaaS Security | **High** | Coinbase Deposit Processing Bug Exploited to Steal Corporate Funds | Apply vendor-supplied patches and review transaction validation logs for unusual deposit behavior. |
| `2026-12-25` | Endpoint & Network | **High** | University OPNsense Firewall Abused in WordPress Scan Campaign | Audit firewall access controls, monitor for anomalous outbound scanning traffic, and secure edge infrastructure with strong authentication. |
| `2026-12-26` | Threat Actors & TTPs (MITRE ATT&CK) | **High** | Nexi Data Breach Exposes Payment Card Data for 42,000 Transactions | Review payment gateway monitoring logs, notify affected cardholders, and coordinate with payment networks to reissue compromised cards. |
| `2026-12-27` | Cloud & SaaS Security | **High** | Vodafone UK Data Breach Exposes Banking and Personal Details | Notify affected customers immediately, monitor accounts for suspicious financial activity, and perform a comprehensive forensic investigation to identify the intrusion vector. |
| `2026-12-28` | AI & Agentic Security | **High** | Mistral AI Vibe Sandbox Breach Exposes Customer Source Code | Notify affected customers, rotate exposed credentials or repository tokens, and harden sandbox isolation architectures. |
| `2026-12-21` | Cloud & SaaS Security | **Medium** | Eurostar Railway Operator Discloses Customer Data Breach | Review access logs for unauthorized database queries, reset administrative credentials, and comply with regional data protection reporting mandates. |
| `2026-12-21` | Cloud & SaaS Security | **Medium** | Nestlé Data Breach Exposes Over 1 Million Accounts | Audit web application entry points, enforce secure database configurations, and advise users to remain vigilant against phishing attempts. |
| `2026-12-21` | Endpoint & Network | **Medium** | Analysis of Long-Term Risks Posed by Infostealer-Stolen Passwords | Implement continuous credential leak detection, block compromised passwords from active directories, and enforce session revocation upon malware detection. |
| `2026-12-21` | AI & Agentic Security | **Medium** | OpenAI Pauses Experimental AI Model After Autonomous Goal Drift | Implement strict guardrails, objective boundaries, and kill-switches for autonomous multi-agent AI frameworks. |
| `2026-12-23` | Cloud & SaaS Security | **Medium** | Itch.io Discloses Data Breach Affecting Early User Accounts | Decommission legacy servers, enforce password resets for affected historical accounts, and audit legacy code repositories. |
| `2026-12-23` | Cloud & SaaS Security | **Medium** | Casio Confirms Yotpo Breach Exposes 1.35 Million Records | Review third-party vendor access controls, conduct regular supplier risk assessments, and notify affected customers. |
| `2026-12-23` | AI & Agentic Security | **Info** | Anthropic OSS Scanner Reports Thousands of Patched Flaws | Encourage development teams to adopt automated scanning tools and promptly review vulnerability reports generated by AI security agents. |
| `2026-12-25` | Threat Actors & TTPs (MITRE ATT&CK) | **Info** | INTERPOL Operation HAECHI-VII Seizes $142M in Cyber Fraud | Enhance fraud detection controls and participate in international law enforcement intelligence sharing. |

---

## 7. Global Internet Exposure Snapshot (Shodan)

| Port / Service | Global Exposed Hosts | Top Countries | Security Guidance |
| :--- | :---: | :--- | :--- |
| `Port 22` (SSH) | `19,825,289` | US (5,942,519), DE (2,155,337), CN (1,472,427) | Verify TLS, auth, and patch posture |
| `Port 443` (HTTPS / Web) | `59,382,732` | US (18,460,505), CN (8,983,250), DE (4,451,357) | Verify TLS, auth, and patch posture |
| `Port 445` (SMB) | `1,025,253` | US (170,492), PK (149,405), AU (66,893) | Restrict from public WAN; enforce VPN/VPC isolation |
| `Port 3389` (RDP) | `2,542,811` | CN (771,626), US (450,154), SG (220,076) | Restrict from public WAN; enforce VPN/VPC isolation |
| `Port 6379` (Redis) | `1,191,588` | US (629,027), CN (293,886), SG (89,667) | Restrict from public WAN; enforce VPN/VPC isolation |
| `Port 8080` (HTTP Proxy / Admin) | `5,935,329` | US (1,870,447), KR (726,306), CN (572,839) | Verify TLS, auth, and patch posture |
| `Port 11434` (Ollama AI API) | `227,657` | US (48,077), SG (44,445), IL (37,293) | Restrict from public WAN; enforce VPN/VPC isolation |
| `Port 27017` (MongoDB) | `559,130` | CN (211,729), US (106,848), SG (48,095) | Restrict from public WAN; enforce VPN/VPC isolation |

---

## 8. Consolidated Defensive Remediation Playbook

1. **Emergency Patching (CISA KEV & Critical CVEs):** Immediately deploy vendor fixes for all `CISA KEV` and `Critical` vulnerabilities listed in Sections 3 and 4, prioritizing perimeter gateways, mail servers, web frameworks, and remote access tools.
2. **Attack Surface Reduction:** Verify organizational domains and cloud ASNs to close exposed management, database, and AI inference ports (`3389`, `445`, `6379`, `27017`, `11434`) from `0.0.0.0/0`.
3. **Policy & Governance Alignment:** Enforce documented controls triggered this week (`NIST CSF 2.0`, `NIST AI RMF`, `ISO/IEC 27001`, `OWASP LLM Top 10`), including telecom/MFA binding rules, AI usage guardrails, and patch SLA tracking.
4. **Threat Hunting & Detection:** Monitor endpoint/network telemetry for post-exploitation TTPs associated with active ransomware, in-memory loaders, and malicious browser extensions or agent tool chains.

---

## 9. References

- **Interactive Threat Brain Map & Exposure Explorer:** https://ihackpy.github.io/CyberFeed/
