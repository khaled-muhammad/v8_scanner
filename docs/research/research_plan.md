# V-8 Scanner - Research Plan

## 1) Project Goal and Research Question
This software engineering project investigates whether an adaptive scanner can improve practical vulnerability detection quality compared with static, rules-only scanning. The core question is: Can asynchronous scanning plus adaptive evasion plus AI validation reduce false positives and duplicate findings while preserving critical true positives?

## 2) Current System Scope (Implemented)
- Language and architecture: Python, modular scanner design.
- Discovery pipeline: HTML crawling, JavaScript endpoint extraction, and API schema discovery.
- Vulnerability modules: SQLi, XSS, RCE, LFI, SSRF, IDOR, CSRF, open redirect, JWT checks, and information disclosure.
- Adaptive request layer: SmartClient response classification, WAF/rate-limit detection, technique ranking, and retry strategy adaptation.
- AI components:
  - Brain: optional planning, payload crafting, response analysis, and chain analysis.
  - Cortex: validation, deduplication, false-positive filtering, autonomous follow-up probing, and narrative summarization.

## 3) Experimental Procedure
- Use only authorized, intentionally vulnerable targets in controlled environments.
- Run repeated scans with fixed configuration baselines and then with adaptive/AI features enabled.
- Collect per-run outputs from JSON reports and Cortex traces.
- Compare against common scanner outputs on the same target conditions for qualitative benchmarking.

## 4) Data Collected
- Raw finding count, validated finding count, duplicate reduction, false-positive count.
- Noise-reduction percentage after validation.
- Vulnerability category coverage and severity distribution.
- Runtime telemetry (request counts, block/rate-limit events, and adaptive behavior statistics).

## 5) Current Measured Result Snapshot
On an authorized local vulnerable target run, V-8 produced 100 raw findings and 41 validated findings after Cortex processing, removing 53 duplicates and dismissing 6 false positives (59.0 percent noise reduction), while retaining high-impact findings (for example SQLi, RCE, SSRF, IDOR, and XSS).

## 6) Risk, Ethics, and Safety
- No testing is performed on systems without explicit authorization.
- No malware development or deployment is included.
- Testing is limited to defensive evaluation and responsible reporting.

## 7) Deliverables
- Reproducible scanner codebase and configuration.
- Structured vulnerability reports (JSON and HTML) with evidence.
- Final abstract, presentation, and engineering documentation for ISEF judging.

## 8) Selected References (for Form 1A bibliography alignment)
- OWASP Web Security Testing Guide.
- OWASP ASVS.
- CWE and OWASP Cheat Sheets for vulnerability classification and remediation guidance.