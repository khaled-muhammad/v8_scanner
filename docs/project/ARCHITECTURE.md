# V-8 Scanner — Architecture

---

## System Architecture Diagram

```mermaid
graph TB
    subgraph Entry["Entry Points"]
        CLI["CLI<br/><code>main.py</code>"]
        API["Flask API<br/><code>api_server.py</code>"]
        MCP["MCP Server<br/><code>mcp_server.py</code>"]
    end

    subgraph Orchestration["Orchestration Layer"]
        ORCH["ScanOrchestrator"]
        PROF["Scan Profiles<br/><i>quick · standard · deep<br/>stealth · bug_bounty · api</i>"]
        LOADER["Scanner Loader"]
    end

    subgraph Intelligence["Intelligence Layer"]
        FP["Target Fingerprinter<br/><i>server · framework · WAF<br/>language · API type · headers</i>"]
        BRAIN["V8 AI Brain<br/><i>plan · analyze · craft · chain</i>"]
        ADAPT["Adaptation Engine<br/><i>throttle · escalate · shift</i>"]
    end

    subgraph Providers["LLM Providers"]
        HC["HackClub<br/><i>DeepSeek R1</i>"]
        GEM["Gemini"]
        OAI["OpenAI"]
        OLL["Ollama<br/><i>Local</i>"]
    end

    subgraph Discovery["Discovery Layer"]
        DC["Dynamic Crawler<br/><i>HTML + JS + API</i>"]
        JSA["JS Analyzer"]
        APID["API Discovery"]
    end

    subgraph Scanning["Scanner Modules"]
        SQLI["SQLi Scanner<br/><i>error · blind · union · extract</i>"]
        XSS["XSS Scanner<br/><i>reflected · stored · DOM</i>"]
        RCE["RCE Scanner<br/><i>command injection</i>"]
        LFI["LFI Scanner<br/><i>path traversal</i>"]
        SSRF["SSRF Scanner<br/><i>internal access</i>"]
        IDOR["IDOR Scanner<br/><i>object reference</i>"]
        JWT["JWT Scanner<br/><i>alg:none · key confusion</i>"]
        CSRF["CSRF Scanner<br/><i>token validation</i>"]
        BAC["BAC Scanner<br/><i>access control</i>"]
        SMUG["Smuggling Scanner<br/><i>CL.TE · TE.CL</i>"]
        REDIR["Open Redirect Scanner"]
    end

    subgraph Evasion["Evasion Layer"]
        EVE["Evasion Engine"]
        POLY["Polyglot Generator<br/><i>per-scanner mutations</i>"]
        WAF["WAF Profiles<br/><i>25+ WAF-specific bypasses</i>"]
        TLS["TLS Fingerprinting<br/><i>Chrome · Firefox · Safari</i>"]
        ENC["Encoding Chains<br/><i>URL · Unicode · HTML · double</i>"]
        FRAG["Request Fragmenter"]
    end

    subgraph Transport["HTTP Transport"]
        SC["SmartClient<br/><i>feedback-aware</i>"]
        AT["Advanced Transport<br/><i>HTTP/2 · custom TLS</i>"]
        RL["Rate Limiter<br/><i>token bucket · jitter</i>"]
    end

    subgraph OOB["Out-of-Band Detection"]
        OOBS["OOB Server"]
        OOBC["OOB Client"]
    end

    subgraph Enrichment["Post-Scan Enrichment"]
        CVSS["CVSS 3.1 Scorer"]
        CHAIN["Chain Detector<br/><i>10 exploitation chains</i>"]
        REM["Remediation KB<br/><i>CWE · OWASP · fix steps</i>"]
        EVID["Evidence Collector<br/><i>req/resp pairs · curl cmds</i>"]
    end

    subgraph Output["Output Layer"]
        JSON["JSON Report"]
        HTML["HTML Report<br/><i>visual dashboard</i>"]
        EVIDF["Evidence Files<br/><i>HTTP exchanges</i>"]
        DASH["Live Dashboard<br/><i>Rich terminal UI</i>"]
    end

    %% Flow
    CLI --> ORCH
    API --> ORCH
    MCP --> ORCH

    ORCH --> PROF
    ORCH --> FP
    ORCH --> BRAIN
    ORCH --> DC
    ORCH --> LOADER
    ORCH --> ADAPT

    BRAIN --> HC
    BRAIN --> GEM
    BRAIN --> OAI
    BRAIN --> OLL

    DC --> JSA
    DC --> APID

    LOADER --> SQLI
    LOADER --> XSS
    LOADER --> RCE
    LOADER --> LFI
    LOADER --> SSRF
    LOADER --> IDOR
    LOADER --> JWT
    LOADER --> CSRF
    LOADER --> BAC
    LOADER --> SMUG
    LOADER --> REDIR

    SQLI --> SC
    XSS --> SC
    RCE --> SC
    LFI --> SC
    SSRF --> SC
    SSRF --> OOBS

    SC --> AT
    SC --> RL
    AT --> TLS
    SC --> EVE
    EVE --> POLY
    EVE --> WAF
    EVE --> ENC
    EVE --> FRAG

    ORCH --> CVSS
    ORCH --> CHAIN
    ORCH --> REM
    ORCH --> EVID

    ORCH --> JSON
    ORCH --> HTML
    ORCH --> EVIDF
    CLI --> DASH

    %% Styling
    classDef entry fill:#1a1a2e,stroke:#00d4ff,color:#00d4ff,stroke-width:2px
    classDef orch fill:#16213e,stroke:#9d50bb,color:#e0e0e0,stroke-width:2px
    classDef intel fill:#0f3460,stroke:#e94560,color:#e0e0e0,stroke-width:2px
    classDef scan fill:#1a1a2e,stroke:#ff6b6b,color:#ff6b6b,stroke-width:1px
    classDef evasion fill:#1a1a2e,stroke:#ffd93d,color:#ffd93d,stroke-width:1px
    classDef transport fill:#1a1a2e,stroke:#6bcb77,color:#6bcb77,stroke-width:1px
    classDef enrich fill:#1a1a2e,stroke:#4d96ff,color:#4d96ff,stroke-width:1px
    classDef output fill:#1a1a2e,stroke:#c0c0c0,color:#c0c0c0,stroke-width:1px

    class CLI,API,MCP entry
    class ORCH,PROF,LOADER orch
    class FP,BRAIN,ADAPT,HC,GEM,OAI,OLL intel
    class SQLI,XSS,RCE,LFI,SSRF,IDOR,JWT,CSRF,BAC,SMUG,REDIR scan
    class EVE,POLY,WAF,TLS,ENC,FRAG evasion
    class SC,AT,RL transport
    class CVSS,CHAIN,REM,EVID enrich
    class JSON,HTML,EVIDF,DASH output
```

---

## Scan Pipeline (Sequential Flow)

```mermaid
sequenceDiagram
    participant U as User / Agent
    participant O as Orchestrator
    participant P as Profiles
    participant F as Fingerprinter
    participant B as AI Brain
    participant C as Crawler
    participant S as Scanners (x11)
    participant E as Evasion Engine
    participant T as HTTP Transport
    participant R as Enrichment
    participant Out as Reports

    U->>O: run(config)

    Note over O,P: Phase 1 — Configure
    O->>P: apply_profile("bug_bounty")
    P-->>O: config updated

    Note over O,F: Phase 2 — Fingerprint
    O->>F: fingerprint_target(url)
    F->>T: GET target
    T-->>F: response
    F-->>O: FingerprintResult (server, WAF, framework, lang)
    Note over O: WAF detected? → escalate evasion

    Note over O,B: Phase 3 — Plan (optional)
    O->>B: plan_scan(url, headers, body)
    B-->>O: ScanPlan (priority, evasion_level)

    Note over O,C: Phase 4 — Discover
    O->>C: crawl(url, depth=3)
    C->>T: fetch pages + JS
    C-->>O: discovered_urls[]

    Note over O,S: Phase 5 — Scan
    loop For each URL (concurrent)
        loop For each Scanner
            O->>S: execute(url)
            S->>E: mutate_payload(payload, waf_type)
            E-->>S: evasion_payload
            S->>T: request(url, payload)
            T-->>S: response
            S-->>O: findings[]
            Note over O: CVSS scored in real-time
        end
    end

    Note over O,R: Phase 6 — Enrich
    O->>R: enrich_remediation(findings)
    O->>R: detect_chains(findings)
    O->>R: evidence.enrich(findings)
    O->>B: analyze_chains(findings)

    Note over O,Out: Phase 7 — Report
    O->>Out: save_json(findings)
    O->>Out: generate_html(findings)
    O->>Out: evidence.save()
    O-->>U: ScanResult
```

---

## Module Dependency Map

```mermaid
graph LR
    subgraph Core["Core"]
        CONFIG["config.py"]
        BASE["scanner_base.py"]
        STATS["scan_statistics.py"]
        RL["rate_limiter.py"]
    end

    subgraph Scanners["Scanners"]
        S1["sqli/"]
        S2["xss/"]
        S3["rce/"]
        S4["lfi/"]
        S5["ssrf/"]
        S6["idor/"]
        S7["jwt/"]
        S8["csrf/"]
        S9["bac/"]
        S10["smuggling/"]
        S11["open_redirect/"]
    end

    subgraph Infra["Infrastructure"]
        HTTP["http/smart_client"]
        EVAS["evasion/engine"]
        DISC["discovery/"]
        OOB["oob/"]
    end

    CONFIG --> BASE
    BASE --> S1
    BASE --> S2
    BASE --> S3
    BASE --> S4
    BASE --> S5
    BASE --> S6
    BASE --> S7
    BASE --> S8
    BASE --> S9
    BASE --> S10
    BASE --> S11

    S1 --> HTTP
    S2 --> HTTP
    S3 --> HTTP
    S5 --> OOB
    HTTP --> EVAS
    HTTP --> RL

    DISC --> HTTP
```

---

## Directory Structure

```
V_8 scanner/
│
├── main.py                          # CLI entry
├── api_server.py                    # REST API entry
├── mcp_server.py                    # MCP entry
├── .env                             # HACKCLUB_API_KEY
│
├── src/
│   ├── ai/                          # LLM intelligence
│   │   ├── brain.py                 #   Central AI coordinator
│   │   ├── planner.py               #   Pre-scan planning
│   │   ├── analyzer.py              #   Response analysis
│   │   ├── payload_crafter.py       #   AI payload generation
│   │   ├── chain_builder.py         #   AI chain analysis
│   │   └── providers/               #   LLM backends
│   │       ├── hackclub.py          #     DeepSeek R1 (primary)
│   │       ├── gemini.py            #     Google Gemini
│   │       ├── openai_provider.py   #     OpenAI GPT
│   │       ├── ollama.py            #     Local Ollama
│   │       └── router.py            #     Auto-failover router
│   │
│   ├── core/                        # Shared infrastructure
│   │   ├── config.py                #   ScannerConfig (49 fields)
│   │   ├── scanner_base.py          #   BaseScanner + Vulnerability
│   │   ├── scan_profiles.py         #   6 scan presets
│   │   ├── fingerprinter.py         #   Target tech detection
│   │   ├── cvss.py                  #   CVSS 3.1 calculator
│   │   ├── chain_detector.py        #   10 exploit chain rules
│   │   ├── evidence.py              #   HTTP exchange capture
│   │   ├── remediation.py           #   CWE/OWASP/fix KB
│   │   ├── adaptation/              #   Adaptive evasion
│   │   └── rate_limiter.py          #   Token bucket limiter
│   │
│   ├── scanners/                    # 11 vulnerability scanners
│   │   ├── sqli/                    #   SQL Injection (6 sub-modules)
│   │   ├── xss/                     #   Cross-Site Scripting (8 sub-modules)
│   │   ├── rce/                     #   Remote Code Execution
│   │   ├── lfi/                     #   Local File Inclusion
│   │   ├── ssrf/                    #   Server-Side Request Forgery
│   │   ├── idor/                    #   Insecure Direct Object Ref
│   │   ├── jwt/                     #   JWT Weakness
│   │   ├── csrf/                    #   Cross-Site Request Forgery
│   │   ├── bac/                     #   Broken Access Control
│   │   ├── smuggling/               #   HTTP Request Smuggling
│   │   └── open_redirect/           #   URL Open Redirect
│   │
│   ├── evasion/                     # WAF evasion system
│   │   ├── engine.py                #   Evasion coordinator
│   │   ├── polyglot/                #   Per-scanner payload mutations
│   │   │   └── waf/profiles/        #     25 WAF-specific profiles
│   │   ├── tls_fingerprint.py       #   Browser TLS impersonation
│   │   ├── encoding_chains.py       #   Multi-layer encoding
│   │   └── request_fragmenter/      #   HTTP chunking/splitting
│   │
│   ├── http/                        # HTTP transport
│   │   ├── smart_client.py          #   Feedback-aware client
│   │   └── advanced_transport.py    #   HTTP/2 + custom TLS
│   │
│   ├── orchestration/               # Scan lifecycle
│   │   ├── orchestrator.py          #   Main pipeline controller
│   │   ├── scanner_loader.py        #   Dynamic scanner loading
│   │   └── types.py                 #   ScanResult, ScanProgress
│   │
│   ├── discovery/                   # Target discovery
│   │   ├── crawler.py               #   HTML link extraction
│   │   ├── js_analyzer.py           #   JavaScript endpoint parsing
│   │   └── api_discovery.py         #   REST/GraphQL detection
│   │
│   ├── oob/                         # Out-of-band detection
│   │   ├── server.py                #   DNS/HTTP callback server
│   │   └── client.py                #   Interaction polling
│   │
│   ├── reporting/                   # Output generation
│   │   └── manager.py               #   JSON + HTML reports
│   │
│   ├── services/                    # Shared services
│   │   ├── dynamic_crawler.py       #   Playwright-powered crawler
│   │   └── session_manager.py       #   Auth session handling
│   │
│   ├── CLI/                         # Terminal interface
│   │   ├── runner.py                #   Scan executor + live dashboard
│   │   ├── display.py               #   Rich UI components
│   │   └── arguments.py             #   CLI argument parser
│   │
│   └── utils/                       # Shared utilities
│
├── hexstrike/                       # AI agent integration
│   ├── mcp/                         #   FastMCP server
│   │   ├── server.py                #     MCP setup + tool registration
│   │   └── tools/                   #     18 tool modules
│   │       ├── v8_scanners.py       #       V-8 native scanning
│   │       ├── v8_orchestrator.py   #       Full scan orchestration
│   │       ├── v8_ai.py             #       AI brain tools
│   │       ├── recon.py             #       Reconnaissance
│   │       ├── network.py           #       Network scanning
│   │       └── ...                  #       (13 more tool modules)
│   │
│   └── server/                      #   Flask REST API
│       ├── config.py                #     Rate limiting + auth middleware
│       └── routes/                  #     14 route modules
│
└── demo-app/                        # Test target
    └── app.py                       #   Intentionally vulnerable Flask app
```

---

## Technology Stack

```mermaid
graph TB
    subgraph App["Application Layer"]
        PY["Python 3.10+"]
        ASYNC["asyncio"]
    end

    subgraph Net["Networking"]
        HTTPX["httpx<br/><i>HTTP/2 + async</i>"]
        CURL["curl_cffi<br/><i>TLS fingerprinting</i>"]
        PW["Playwright<br/><i>JS rendering</i>"]
    end

    subgraph AI["AI / LLM"]
        OAISDK["OpenAI SDK<br/><i>HackClub + OpenAI</i>"]
        GOOG["google-generativeai<br/><i>Gemini</i>"]
    end

    subgraph UI["User Interface"]
        RICH["Rich<br/><i>Terminal dashboard</i>"]
        FLASK["Flask<br/><i>REST API</i>"]
        FMCP["FastMCP<br/><i>AI agent protocol</i>"]
    end

    subgraph Data["Data & Config"]
        PYD["pydantic"]
        SA["SQLAlchemy"]
        YAML["PyYAML"]
        DOT["python-dotenv"]
    end

    PY --> ASYNC
    ASYNC --> HTTPX
    ASYNC --> CURL
    ASYNC --> PW
    ASYNC --> OAISDK
    ASYNC --> GOOG
    PY --> RICH
    PY --> FLASK
    PY --> FMCP
    PY --> PYD
    PY --> SA
```

---

*V-8 Scanner Architecture — ISEF 2026*
