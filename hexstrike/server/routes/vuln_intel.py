# HexStrike AI - Vulnerability intelligence routes
"""Flask blueprint for CVE intelligence, attack chains, threat feeds, and zero-day research."""

from flask import Blueprint, jsonify, request
from datetime import datetime
from hexstrike.server.config import logger
from hexstrike.server.cve_intelligence import CVEIntelligenceManager, VulnerabilityCorrelator
from hexstrike.server.exploit_generator import AIExploitGenerator

vuln_intel_bp = Blueprint('vuln_intel', __name__)
cve_intelligence = CVEIntelligenceManager()
vulnerability_correlator = VulnerabilityCorrelator()
exploit_generator = AIExploitGenerator()


@vuln_intel_bp.route("/api/vuln-intel/attack-chains", methods=["POST"])
def attack_chains():
    """Discover multi-stage attack chains; enhance top 2 with exploit generation."""
    try:
        params = request.json or {}
        target_software = params.get("target_software")
        attack_depth = params.get("attack_depth", 3)
        include_zero_days = params.get("include_zero_days", False)

        if not target_software:
            logger.warning("⚠️  attack-chains requires target_software")
            return jsonify({
                "success": False,
                "error": "target_software is required",
                "timestamp": datetime.utcnow().isoformat()
            }), 400

        result = vulnerability_correlator.find_attack_chains(target_software, max_depth=attack_depth)
        if not result.get("success"):
            return jsonify({
                "success": False,
                "error": result.get("error", "Failed to find attack chains"),
                "timestamp": datetime.utcnow().isoformat()
            }), 500

        chains = result.get("attack_chains", [])
        enhanced_chains = []
        for i, chain in enumerate(chains[:2]):
            try:
                vuln = (chain.get("stages") or [{}])[0].get("vulnerability") or {}
                cve_id = vuln.get("cve_id", "CVE-UNKNOWN")
                cve_data = {"cve_id": cve_id, **vuln}
                exploit_result = exploit_generator.generate_exploit_from_cve(
                    cve_data,
                    {"target": target_software, "chain": chain}
                )
                enhanced_chains.append({
                    **chain,
                    "exploit_generated": exploit_result.get("success", False),
                    "exploit_preview": (exploit_result.get("exploit_code", "") or "")[:500]
                })
            except Exception as e:
                logger.warning(f"⚠️  Exploit generation for chain {i}: {e}")
                enhanced_chains.append({**chain, "exploit_generated": False, "exploit_error": str(e)})

        result["attack_chains"] = enhanced_chains + chains[2:]
        result["include_zero_days"] = include_zero_days
        result["timestamp"] = datetime.utcnow().isoformat()
        logger.info(f"🔗 Attack chains: target={target_software} count={len(chains)}")

        return jsonify(result)
    except Exception as e:
        logger.error(f"💥 Error in attack-chains: {str(e)}")
        return jsonify({
            "success": False,
            "error": str(e),
            "timestamp": datetime.utcnow().isoformat()
        }), 500


@vuln_intel_bp.route("/api/vuln-intel/threat-feeds", methods=["POST"])
def threat_feeds():
    """Aggregate threat intelligence from indicators (CVE, IP, hash); compute threat_score and recommendations."""
    try:
        params = request.json or {}
        indicators_raw = params.get("indicators")
        timeframe = params.get("timeframe", "24h")
        sources = params.get("sources", [])

        if indicators_raw is None:
            return jsonify({
                "success": False,
                "error": "indicators is required (list or comma-separated string)",
                "timestamp": datetime.utcnow().isoformat()
            }), 400

        if isinstance(indicators_raw, str):
            indicators = [x.strip() for x in indicators_raw.split(",") if x.strip()]
        else:
            indicators = list(indicators_raw) if indicators_raw else []

        if not indicators:
            return jsonify({
                "success": False,
                "error": "No indicators provided",
                "timestamp": datetime.utcnow().isoformat()
            }), 400

        results = []
        threat_score = 0.0
        for ind in indicators:
            ind_lower = ind.lower().strip()
            if ind_lower.startswith("cve-"):
                # CVE: analyze exploitability
                exploitability = "MEDIUM"
                if "2024" in ind or "2025" in ind:
                    exploitability = "HIGH"
                results.append({"indicator": ind, "type": "cve", "exploitability": exploitability})
                threat_score += 40 if exploitability == "HIGH" else 25
            elif ind.replace(".", "").replace(":", "").isdigit() or ":" in ind:
                # IP or IP:port
                results.append({"indicator": ind, "type": "ip", "reputation": "unknown"})
                threat_score += 20
            else:
                # Hash-like
                results.append({"indicator": ind, "type": "hash", "reputation": "unknown"})
                threat_score += 30

        threat_score = min(100.0, threat_score / max(len(indicators), 1) * 1.5)
        if threat_score >= 70:
            recommendations = ["Immediate isolation recommended", "Escalate to SOC", "Block indicators if validated"]
        elif threat_score >= 40:
            recommendations = ["Monitor related assets", "Review logs for indicator presence", "Consider blocking"]
        else:
            recommendations = ["Add to watchlist", "Routine intelligence review"]

        logger.info(f"📊 Threat feeds: indicators={len(indicators)} threat_score={threat_score:.1f}")

        return jsonify({
            "success": True,
            "indicators": results,
            "threat_score": round(threat_score, 1),
            "timeframe": timeframe,
            "sources": sources,
            "recommendations": recommendations,
            "timestamp": datetime.utcnow().isoformat()
        })
    except Exception as e:
        logger.error(f"💥 Error in threat-feeds: {str(e)}")
        return jsonify({
            "success": False,
            "error": str(e),
            "timestamp": datetime.utcnow().isoformat()
        }), 500


@vuln_intel_bp.route("/api/vuln-intel/zero-day-research", methods=["POST"])
def zero_day_research():
    """Automated zero-day research: research areas by software type, simulated discovery, risk and recommendations."""
    try:
        params = request.json or {}
        target_software = params.get("target_software")
        analysis_depth = params.get("analysis_depth", "standard")
        source_code_url = params.get("source_code_url", "")

        if not target_software:
            logger.warning("⚠️  zero-day-research requires target_software")
            return jsonify({
                "success": False,
                "error": "target_software is required",
                "timestamp": datetime.utcnow().isoformat()
            }), 400

        target_lower = target_software.lower()
        is_web = any(x in target_lower for x in ["web", "http", "api", "cms", "framework", "php", "node", "django", "flask", "rails"])
        if is_web:
            research_areas = ["Input validation", "Authentication/authorization", "Deserialization", "Template injection", "SSRF", "File upload"]
        else:
            research_areas = ["Memory corruption", "Privilege escalation", "Parser logic", "Protocol handling", "Driver interaction"]

        if source_code_url:
            research_areas.append("Source code audit")

        depth_mult = {"quick": 0.5, "standard": 1.0, "deep": 2.0}.get(analysis_depth, 1.0)
        simulated_findings = []
        if analysis_depth != "quick":
            simulated_findings = [
                {"area": research_areas[0], "likelihood": "medium", "impact": "high"},
                {"area": research_areas[1], "likelihood": "low", "impact": "critical"}
            ]

        risk_level = "HIGH" if depth_mult >= 1.0 and simulated_findings else "MEDIUM"
        recommendations = [
            "Conduct responsible disclosure if findings are validated",
            "Use isolated lab for any exploit development",
            "Document all steps for reproducibility"
        ]

        logger.info(f"🔬 Zero-day research: target={target_software} depth={analysis_depth}")

        return jsonify({
            "success": True,
            "target_software": target_software,
            "analysis_depth": analysis_depth,
            "source_code_url": source_code_url or None,
            "research_areas": research_areas,
            "simulated_findings": simulated_findings,
            "risk_assessment": risk_level,
            "recommendations": recommendations,
            "timestamp": datetime.utcnow().isoformat()
        })
    except Exception as e:
        logger.error(f"💥 Error in zero-day-research: {str(e)}")
        return jsonify({
            "success": False,
            "error": str(e),
            "timestamp": datetime.utcnow().isoformat()
        }), 500
