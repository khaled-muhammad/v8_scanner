"""Phase 0 Go/No-Go Benchmark Evaluator for V-8 Scanner.

Compares a V-8 JSON scan report against benchmarks/manifest.json and emits
Precision, Recall, F1, FP Rate, Mandatory Category Coverage, and a GO/NO-GO verdict.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
from urllib.parse import urlparse

METADATA_TYPES = {"exploitation_chains", "target_fingerprint", "ai_cortex_summary"}


def normalize_category(raw_type: str) -> str:
    t = (raw_type or "").lower()
    if "sql" in t:
        return "sqli"
    if "xss" in t:
        return "xss"
    if "rce" in t or "command" in t:
        return "rce"
    if "lfi" in t or "traversal" in t:
        return "lfi"
    if "ssrf" in t:
        return "ssrf"
    if "idor" in t:
        return "idor"
    if "jwt" in t:
        return "jwt"
    if "csrf" in t:
        return "csrf"
    if "redirect" in t:
        return "open_redirect"
    if "info" in t or "disclosure" in t:
        return "info_disclosure"
    if "bac" in t or "access control" in t:
        return "bac"
    return t.strip() or "unknown"


def _matches_truth(finding: Dict[str, Any], truth: Dict[str, Any]) -> bool:
    f_cat = normalize_category(str(finding.get("type", finding.get("vuln_type", ""))))
    if f_cat != truth["category"]:
        return False

    f_path = urlparse(str(finding.get("url", ""))).path or "/"
    t_path = truth["path"]
    if t_path.endswith("/") and len(t_path) > 1:
        if not f_path.startswith(t_path):
            return False
    elif t_path != "/":
        if f_path != t_path:
            return False

    t_param = (truth.get("param") or "").lower()
    f_param = str(finding.get("param", finding.get("parameter", "")) or "").lower()
    if t_param and f_param and t_param != f_param:
        return False
    return True


def evaluate_report(
    report_items: List[Dict[str, Any]],
    target_manifest: Dict[str, Any],
    thresholds: Dict[str, Any],
) -> Dict[str, Any]:
    findings = [
        it for it in report_items
        if str(it.get("type", it.get("vuln_type", ""))) not in METADATA_TYPES
    ]
    ground_truth = target_manifest.get("ground_truth", [])
    matched_truth_ids: Set[str] = set()
    tp_findings: List[Dict[str, Any]] = []
    fp_findings: List[Dict[str, Any]] = []

    for f in findings:
        matched = None
        for gt in ground_truth:
            if _matches_truth(f, gt):
                matched = gt
                break
        if matched:
            matched_truth_ids.add(matched["id"])
            tp_findings.append(f)
        else:
            fp_findings.append(f)

    missed_truth = [gt for gt in ground_truth if gt["id"] not in matched_truth_ids]
    tp = len(matched_truth_ids)
    fn = len(missed_truth)
    fp = len(fp_findings)

    recall = tp / (tp + fn) if (tp + fn) else 1.0
    precision = tp / (tp + fp) if (tp + fp) else (1.0 if fp == 0 else 0.0)
    fp_rate = fp / len(findings) if findings else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    hit_categories = {
        gt["category"] for gt in ground_truth if gt["id"] in matched_truth_ids
    }
    target_categories = {gt["category"] for gt in ground_truth}
    mandatory = [
        c for c in thresholds.get("mandatory_categories", []) if c in target_categories
    ]
    missing_mandatory = [c for c in mandatory if c not in hit_categories]

    min_recall = float(thresholds.get("min_recall", 0.75))
    max_fp_rate = float(thresholds.get("max_fp_rate", 0.10))
    passed = (
        recall >= min_recall
        and fp_rate <= max_fp_rate
        and len(missing_mandatory) == 0
    )

    return {
        "gate_passed": passed,
        "verdict": "GO" if passed else "NO-GO",
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "total_reported": len(findings),
        "total_ground_truth": len(ground_truth),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fp_rate": round(fp_rate, 4),
        "matched_ids": sorted(matched_truth_ids),
        "missed_ids": [m["id"] for m in missed_truth],
        "missing_mandatory_categories": missing_mandatory,
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate V-8 Scanner report against Phase 0 manifest")
    parser.add_argument("--manifest", default="benchmarks/manifest.json", help="Path to manifest.json")
    parser.add_argument("--target", required=True, help="Target key in manifest (e.g. medportal)")
    parser.add_argument("--report", required=True, help="Path to V-8 JSON report")
    args = parser.parse_args(argv)

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    if args.target not in manifest.get("targets", {}):
        print(f"Unknown target '{args.target}'. Available: {list(manifest.get('targets', {}).keys())}")
        return 2

    raw_report = json.loads(Path(args.report).read_text(encoding="utf-8"))
    items = raw_report if isinstance(raw_report, list) else raw_report.get("findings", raw_report.get("vulnerabilities", []))

    scorecard = evaluate_report(items, manifest["targets"][args.target], manifest.get("gate_thresholds", {}))
    print(json.dumps(scorecard, indent=2))
    return 0 if scorecard["gate_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
