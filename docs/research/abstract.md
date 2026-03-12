# V-8 Scanner: Adaptive AI-Validated Web Vulnerability Discovery

## Purpose
Modern web vulnerability scanners often generate high noise, miss API and dynamic application paths, or fail under defensive controls. This project developed V-8 Scanner to improve practical detection quality by combining asynchronous scanning, adaptive evasion, dynamic discovery, and AI-based validation.

## Procedure
I implemented V-8 in Python with a modular architecture. The system includes dynamic endpoint discovery (HTML crawl, JavaScript analysis, and API schema discovery), multi-module testing (SQL injection, XSS, command injection, LFI, SSRF, IDOR, CSRF, open redirect, and information disclosure), and a SmartClient that classifies responses and adapts request techniques against WAF and rate-limit behavior. I also implemented an optional AI Brain and Cortex pipeline for scan planning, payload refinement, autonomous follow-up probing, finding deduplication, and narrative risk summarization.

## Observations and Results
In authorized tests on an intentionally vulnerable local web target, one full run reported 100 raw findings. After Cortex validation, output was reduced to 41 validated findings, with 53 duplicates removed and 6 false positives dismissed, corresponding to 59.0 percent noise reduction. The validated set included high-impact categories such as SQL injection, command injection, SSRF, IDOR, and reflected XSS, with evidence-rich JSON reporting for reproducibility.

## Conclusions
V-8 Scanner improved actionable signal quality by reducing duplicate and false-positive noise while preserving critical findings. The results support the use of adaptive scanning plus AI validation as a practical approach for faster, higher-confidence web security assessment.