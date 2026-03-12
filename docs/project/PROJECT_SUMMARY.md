# V-8 Scanner — Project Summary

**Autonomous Offensive Security Research Platform**
*ISEF 2026 Edition*

---

## What It Is

V-8 Scanner is an AI-augmented web vulnerability scanner that autonomously discovers, tests, and reports security flaws in web applications. It combines traditional scanning techniques with LLM-powered intelligence, WAF evasion, and adaptive behavior to simulate real-world attacker methodology.

---

## Core Capabilities

### Vulnerability Scanning (11 Scanner Modules)

| Scanner | Vuln Class | Techniques |
|---------|-----------|------------|
| **SQLi** | SQL Injection | Error-based, blind (boolean + time), UNION, stacked queries, DB fingerprinting, data extraction |
| **XSS** | Cross-Site Scripting | Reflected, stored, DOM-based, context-aware payloads, CSP analysis |
| **RCE** | Remote Code Execution | OS command injection, shell metacharacters, blind command execution |
| **LFI** | Local File Inclusion | Path traversal, null byte injection, wrapper exploitation |
| **SSRF** | Server-Side Request Forgery | Internal network probing, cloud metadata, DNS rebinding, protocol smuggling |
| **IDOR** | Insecure Direct Object Ref | Sequential ID enumeration, UUID prediction, horizontal/vertical access |
| **JWT** | JWT Weaknesses | Algorithm none, key confusion (RS256/HS256), weak secret brute-force |
| **CSRF** | Cross-Site Request Forgery | Missing tokens, SameSite bypass, referer validation bypass |
| **BAC** | Broken Access Control | Endpoint discovery, role escalation, method override |
| **Smuggling** | HTTP Request Smuggling | CL.TE, TE.CL desync detection |
| **Open Redirect** | URL Redirect | Parameter-based, protocol-relative, double-encoding |

### AI Brain (Multi-Provider LLM Integration)

The AI Brain is **optional** — V-8 runs at full capability without it.

| Feature | Description |
|---------|-------------|
| **Scan Planning** | Analyzes target response to recommend scanner priority and evasion level |
| **Response Analysis** | Identifies anomalies and vuln indicators in HTTP responses |
| **Payload Crafting** | Generates context-aware payloads based on tech stack, WAF type, and failed attempts |
| **Chain Analysis** | Discovers multi-step exploitation chains from scan findings |

**Provider Priority:** HackClub (DeepSeek R1) > Gemini > OpenAI > Ollama (local)

### WAF Evasion Engine

- **25+ WAF profiles** (Cloudflare, Akamai, AWS WAF, Imperva, ModSecurity, Sucuri, F5, Fortinet, etc.)
- **Polyglot payloads** — per-scanner, per-WAF mutation strategies
- **Encoding chains** — multi-layer encoding (URL, Unicode, HTML entity, double-encode)
- **TLS fingerprinting** — Chrome/Firefox/Safari impersonation via curl_cffi
- **Adaptive mode** — real-time adjustment of evasion level based on WAF response patterns
- **Request fragmentation** — HTTP chunked transfer and header splitting

### Scan Intelligence

| Feature | Module | Description |
|---------|--------|-------------|
| **Scan Profiles** | `src/core/scan_profiles.py` | 6 presets: `quick`, `standard`, `deep`, `stealth`, `bug_bounty`, `api` |
| **Target Fingerprinting** | `src/core/fingerprinter.py` | Pre-scan tech stack detection (server, framework, CMS, language, WAF, API type, security headers) |
| **CVSS 3.1 Auto-Scoring** | `src/core/cvss.py` | Real-time CVSS base score calculation for every finding |
| **Vulnerability Chaining** | `src/core/chain_detector.py` | 10 rules-based exploitation chains (SSRF->RCE, XSS->ATO, SQLi->Creds, etc.) |
| **Evidence Collection** | `src/core/evidence.py` | HTTP request/response pairs + curl reproduction commands |
| **Remediation KB** | `src/core/remediation.py` | CWE IDs, OWASP Top 10 mapping, fix steps, code examples, references |
| **Adaptation Engine** | `src/core/adaptation/` | Hybrid rule-based + AI tactical adjustments (throttle, escalate, shift technique) |

---

## Architecture Overview

### Scan Pipeline

```
1. CONFIGURE   ->  ScannerConfig + Scan Profile
2. FINGERPRINT ->  Target tech stack, WAF, security headers
3. PLAN        ->  AI Brain scan planning (optional)
4. DISCOVER    ->  DynamicCrawler (HTML + JS + API endpoint discovery)
5. SCAN        ->  All enabled scanners run against discovered URLs
6. ENRICH      ->  CVSS scoring, remediation, chains, evidence
7. REPORT      ->  JSON + HTML report + evidence artifacts
```

### Entry Points

| Entry | Command | Purpose |
|-------|---------|---------|
| **CLI** | `python main.py scan <target>` | Interactive terminal UI with Rich dashboard |
| **API** | `python api_server.py` | Flask REST API for programmatic access |
| **MCP** | `python mcp_server.py` | Model Context Protocol server for AI agent integration |

### Key Data Flow

```
User/Agent
    |
    v
ScanOrchestrator.run()
    |
    +-- apply_profile()         # Preset config
    +-- fingerprint_target()    # Tech detection
    +-- V8Brain.plan_scan()     # AI planning
    +-- DynamicCrawler.crawl()  # URL discovery
    +-- _scan_urls()            # Parallel scanning
    |     |
    |     +-- BaseScanner.execute() -> List[Dict]
    |     +-- _add_finding()
    |           +-- enrich_finding_with_cvss()  # Real-time scoring
    |
    +-- _enrich_findings()      # Post-scan pipeline
    |     +-- enrich_remediation()
    |     +-- evidence.enrich_findings()
    |     +-- detect_chains()
    |     +-- V8Brain.analyze_chains()
    |
    +-- ReportManager.save_json()   # JSON + HTML report
    +-- EvidenceCollector.save()    # Evidence artifacts
    |
    v
ScanResult
```

---

## Configuration

### ScannerConfig Fields (49 options)

**Target:** `target_url`

**Performance:** `concurrency`, `timeout`, `max_retries`

**Rate Limiting:** `requests_per_second`, `rate_limit_min`, `rate_limit_max`, `rate_limit_jitter`

**Evasion:** `enable_evasion`, `adaptive_mode`, `tls_fingerprint`, `evasion_level`, `verify_ssl`

**Scan Modules:** `enable_sqli`, `enable_xss`, `enable_rce`, `enable_lfi`, `enable_ssrf`, `enable_idor`, `enable_jwt`, `enable_csrf`

**Discovery:** `enable_crawl`, `crawl_depth`, `crawl_max_urls`, `static_extensions`

**Auth:** `auth_header`, `auth_cookie`, `login_url`, `login_data`

**Proxy:** `proxy`

**Output:** `output_format`, `output_path`, `verbose`, `debug`, `log_file`

**OOB:** `oob_provider`, `oob_domain`

**AI Brain:** `enable_ai_brain`, `ai_provider`, `ai_api_key`, `ai_hackclub_key`, `ai_model`, `ai_ollama_model`

**Scan Profile:** `scan_profile` (quick / standard / deep / stealth / bug_bounty / api)

**Enrichment:** `collect_evidence`, `auto_cvss`, `detect_chains`, `enrich_remediation`, `fingerprint_target`

**Standard:** `user_agent`, `custom_headers`, `scan_timeout`, `wordlist_path`

---

## Output

### Per Finding

Each vulnerability finding includes:

- **Type** — vulnerability class (e.g., `sqli`, `xss`)
- **URL** — affected endpoint
- **Parameter** — vulnerable parameter
- **Payload** — exploit payload used
- **Severity** — critical / high / medium / low / info
- **Evidence** — response excerpt proving the vuln
- **CVSS 3.1** — numeric score, severity label, vector string
- **CWE** — Common Weakness Enumeration ID
- **OWASP** — Top 10 2021 mapping
- **Remediation** — prioritized fix steps with code examples
- **References** — OWASP/CWE links

### Reports

- **JSON** — machine-readable full scan data (`reports/scan_*.json`)
- **HTML** — professional visual report with severity dashboard (`reports/scan_*.html`)
- **Evidence** — HTTP exchange recordings with curl commands (`reports/evidence/`)

---

## Project Structure

```
V_8 scanner/
├── main.py                    # CLI entry point
├── api_server.py              # Flask API entry point
├── mcp_server.py              # MCP server entry point
├── requirements.txt           # All dependencies
├── pyproject.toml             # Package metadata
├── .env                       # API keys (HACKCLUB_API_KEY)
│
├── src/                       # Core scanning engine
│   ├── ai/                    #   LLM brain (planning, analysis, crafting)
│   │   └── providers/         #     HackClub, Gemini, OpenAI, Ollama
│   ├── auth/                  #   Authentication management
│   ├── CLI/                   #   Terminal UI and argument parsing
│   ├── core/                  #   Config, base classes, CVSS, chains, evidence
│   │   ├── adaptation/        #     Adaptive evasion engine
│   │   └── payloads/          #     Payload generation
│   ├── discovery/             #   URL crawling, JS analysis, API discovery
│   ├── evasion/               #   WAF evasion, polyglots, TLS fingerprinting
│   │   └── polyglot/          #     Per-scanner, per-WAF payload mutations
│   │       └── waf/profiles/  #       25+ WAF-specific bypass profiles
│   ├── http/                  #   HTTP client, transport, smart client
│   ├── oob/                   #   Out-of-band detection server
│   ├── orchestration/         #   Scan orchestrator and scanner loader
│   ├── reporting/             #   JSON and HTML report generation
│   ├── scanners/              #   11 vulnerability scanner modules
│   ├── services/              #   Dynamic crawler, session manager
│   └── utils/                 #   Shared utilities
│
├── hexstrike/                 # AI agent integration layer
│   ├── mcp/                   #   FastMCP server + 18 tool modules
│   └── server/                #   Flask API + route handlers
│
├── demo-app/                  # Intentionally vulnerable test app
│   ├── app.py                 #   Flask app with SQLi, XSS, JWT vulns
│   └── templates/             #   Web UI templates
│
└── docs/                      # Documentation and research materials
    ├── research/              #   Abstract, research plan (md + txt)
    ├── project/               #   Architecture, project summary
    ├── presentations/        #   ISEF and general presentation slides
    │   ├── isef/              #     ISEF-specific
    │   └── general/           #     General presentation
    ├── user-guide/            #   User guide (HTML, assets)
    └── diagrams/              #   Standalone diagrams
```

---

## Tech Stack

| Layer | Technologies |
|-------|-------------|
| **Language** | Python 3.10+ |
| **HTTP** | httpx (HTTP/2), curl_cffi (TLS fingerprinting) |
| **Async** | asyncio, anyio |
| **UI** | Rich (terminal dashboard) |
| **AI** | OpenAI SDK (HackClub proxy / DeepSeek R1), Google Generative AI |
| **Browser** | Playwright (JS crawling) |
| **API** | Flask (REST API), FastMCP (MCP server) |
| **Reporting** | Jinja2, HTML/CSS |
| **Security** | cryptography, jwt |
| **Data** | SQLAlchemy, aiosqlite, pydantic |

---

## Usage Examples

```bash
# Quick scan
python main.py scan https://target.com

# Stealth mode (WAF evasion)
python main.py scan https://target.com --level 8 --adaptive

# Bug bounty profile
python main.py scan https://target.com --profile bug_bounty

# Verbose logging
python main.py scan https://target.com --verbose --debug

# API server mode
python api_server.py --port 8080

# MCP server (for AI agents)
python mcp_server.py
```

---

*V-8 Scanner — Built for ISEF 2026 by V-8 Security Research Team*
