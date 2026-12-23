"""Unit tests for Phase 0 benchmark_eval.py Go/No-Go Gate."""
import json
from pathlib import Path

from benchmarks.benchmark_eval import evaluate_report


def _load_manifest():
    return json.loads(Path("benchmarks/manifest.json").read_text(encoding="utf-8"))


def test_phase0_gate_passes_on_high_recall_zero_fp():
    manifest = _load_manifest()
    target = manifest["targets"]["medportal"]
    # Simulate catching all 11 ground-truth items with 0 FPs
    report = [
        {"type": "SQL Injection (Error-Based)", "url": "http://127.0.0.1:5002/login", "param": "username"},
        {"type": "SQL Injection (Error-Based)", "url": "http://127.0.0.1:5002/api/patients?sort=1", "param": "sort"},
        {"type": "Reflected XSS", "url": "http://127.0.0.1:5002/search?q=x", "param": "q"},
        {"type": "RCE (Command Injection)", "url": "http://127.0.0.1:5002/api/diagnostics?target=x", "param": "target"},
        {"type": "LFI", "url": "http://127.0.0.1:5002/api/reports?file=x", "param": "file"},
        {"type": "SSRF", "url": "http://127.0.0.1:5002/api/proxy?url=x", "param": "url"},
        {"type": "IDOR", "url": "http://127.0.0.1:5002/api/records/2", "param": ""},
        {"type": "JWT", "url": "http://127.0.0.1:5002/", "param": "session_token"},
        {"type": "CSRF", "url": "http://127.0.0.1:5002/settings", "param": ""},
        {"type": "OPEN_REDIRECT", "url": "http://127.0.0.1:5002/goto?url=x", "param": "url"},
        {"type": "Information Disclosure", "url": "http://127.0.0.1:5002/api/debug", "param": ""},
        {"type": "target_fingerprint", "url": "http://127.0.0.1:5002/"},
    ]
    res = evaluate_report(report, target, manifest["gate_thresholds"])
    assert res["gate_passed"] is True
    assert res["verdict"] == "GO"
    assert res["recall"] == 1.0
    assert res["fp"] == 0


def test_phase0_gate_fails_on_low_recall_or_high_fp():
    manifest = _load_manifest()
    target = manifest["targets"]["medportal"]
    report = [
        {"type": "Reflected XSS", "url": "http://127.0.0.1:5002/search?q=x", "param": "q"},
        {"type": "RCE (Command Injection)", "url": "http://127.0.0.1:5002/search?q=x", "param": "q"},
        {"type": "SSRF", "url": "http://127.0.0.1:5002/api/debug", "param": "url"},
    ]
    res = evaluate_report(report, target, manifest["gate_thresholds"])
    assert res["gate_passed"] is False
    assert res["verdict"] == "NO-GO"
    assert res["tp"] == 1
    assert res["fp"] == 2
