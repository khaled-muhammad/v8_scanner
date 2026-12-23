import json
import logging
import os
import html
from datetime import datetime
from typing import List, Dict, Any
from src.core.scanner_base import Vulnerability

logger = logging.getLogger(__name__)

# Severity sort order (critical first)
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class ReportManager:
    """
    The Scribe.
    Handles persistence of scan results to disk (JSON & HTML).
    """
    
    def __init__(self, output_dir: str = "reports"):
        self.output_dir = output_dir
        if not os.path.exists(output_dir):
            os.makedirs(output_dir)

    def save_json(self, results: List[Vulnerability], target: str) -> str:
        """
        Save results to a JSON file.
        Returns the filename.
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_target = target.replace("://", "_").replace("/", "_").replace(":", "_")
        filename = f"scan_{safe_target}_{timestamp}.json"
        filepath = os.path.join(self.output_dir, filename)
        
        data = {
            "target": target,
            "timestamp": datetime.now().isoformat(),
            "count": len(results),
            "findings": [v if isinstance(v, dict) else v.to_dict() for v in results]
        }
        
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=4, ensure_ascii=False)
            logger.info(f"[Reporter] JSON Results saved to {filepath}")
            
            # Auto-generate HTML as well
            self.generate_html_report(results, target, filename.replace(".json", ".html"))
            
            return filepath
        except Exception as e:
            logger.error(f"[Reporter] Failed to save JSON report: {e}")
            return ""

    def _normalize_finding(self, v) -> Dict[str, Any]:
        """Normalize a finding to a dict with standard keys."""
        if isinstance(v, dict):
            return v
        return v.to_dict() if hasattr(v, 'to_dict') else {"type": str(v)}

    def _get_severity(self, v: Dict) -> str:
        sev = v.get('severity') or v.get('cvss_severity', 'info')
        return str(sev).lower()

    def _get_type(self, v: Dict) -> str:
        return v.get('type', 'Unknown')

    def _get_type_group(self, v: Dict) -> str:
        """Return a canonical group name for grouping."""
        t = self._get_type(v).lower()
        if 'sql' in t:
            return 'SQL Injection'
        if 'xss' in t:
            return 'Cross-Site Scripting (XSS)'
        if 'rce' in t or 'command' in t:
            return 'Remote Code Execution (RCE)'
        if 'lfi' in t or 'path' in t or 'local file' in t:
            return 'Local File Inclusion (LFI)'
        if 'ssrf' in t:
            return 'Server-Side Request Forgery (SSRF)'
        if 'idor' in t:
            return 'Insecure Direct Object Reference (IDOR)'
        if 'jwt' in t:
            return 'JWT Vulnerabilities'
        if 'csrf' in t:
            return 'Cross-Site Request Forgery (CSRF)'
        if 'redirect' in t:
            return 'Open Redirect'
        if 'info' in t and 'disclos' in t:
            return 'Information Disclosure'
        if 'chain' in t:
            return 'Exploitation Chains'
        if 'fingerprint' in t:
            return 'Target Fingerprint'
        return t.title()

    def generate_html_report(self, results: List[Vulnerability], target: str, filename: str) -> str:
        """Generate a professional V-8 HTML report — sorted by severity, groupable by type."""
        filepath = os.path.join(self.output_dir, filename)

        # Normalize all findings to dicts
        all_findings = [self._normalize_finding(v) for v in results]
        cortex_summary = next((f for f in all_findings if f.get("type") == "ai_cortex_summary"), None)
        findings = [f for f in all_findings if f.get("type") != "ai_cortex_summary"]

        # Sort by severity (critical first)
        findings.sort(key=lambda v: SEVERITY_ORDER.get(self._get_severity(v), 99))

        # Severity counts
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for v in findings:
            s = self._get_severity(v)
            sev_counts[s] = sev_counts.get(s, 0) + 1

        # Type group counts (for filter bar)
        type_groups: Dict[str, int] = {}
        for v in findings:
            g = self._get_type_group(v)
            type_groups[g] = type_groups.get(g, 0) + 1

        total = len(findings)

        # Build filter buttons HTML
        filter_btns = ""
        for gname, gcount in sorted(type_groups.items(), key=lambda x: -x[1]):
            safe_id = gname.replace(' ', '_').replace('(', '').replace(')', '').replace('-', '')
            filter_btns += f'<button class="filter-btn" data-group="{html.escape(gname)}" onclick="toggleGroup(this)">{html.escape(gname)} <span class="badge">{gcount}</span></button>\n'

        # Build finding cards
        cards_html = ""
        for idx, v in enumerate(findings):
            cards_html += self._render_finding_card(v, idx)

        ai_section_html = ""
        if cortex_summary is not None:
            ai_section_html = self._render_ai_intelligence_section(cortex_summary)
            
        html_content = self._build_html_shell(
            target=target,
            total=total,
            sev_counts=sev_counts,
            filter_btns=filter_btns,
            cards_html=cards_html,
            ai_section_html=ai_section_html,
        )

        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(html_content)
            logger.info(f"[Reporter] HTML Report saved to {filepath}")
            return filepath
        except Exception as e:
            logger.error(f"[Reporter] Failed to save HTML report: {e}")
            return ""

    def _render_finding_card(self, v: Dict, idx: int) -> str:
        """Render a single finding card."""
        v_type = html.escape(str(v.get('type', 'Unknown')))
        v_sev = self._get_severity(v)
        v_group = html.escape(self._get_type_group(v))
        v_url = html.escape(str(v.get('url', 'N/A')))
        v_param = html.escape(str(v.get('param', '')))
        v_payload = html.escape(str(v.get('payload', '')))[:200]
        v_desc = html.escape(str(v.get('description', '')))
        v_evid = html.escape(str(v.get('evidence', '')))[:800]
        v_scanner = html.escape(str(v.get('scanner', '')))
        v_method = html.escape(str(v.get('extra_data', {}).get('method', ''))) if isinstance(v.get('extra_data'), dict) else ''

        # CVSS
        cvss_html = ""
        if v.get("cvss_score"):
            cvss_html = f'<div class="meta-item"><strong>CVSS:</strong> {v["cvss_score"]} ({html.escape(str(v.get("cvss_severity", "")))}) <code class="cvss-vec">{html.escape(str(v.get("cvss_vector", "")))}</code></div>'

        # CWE/OWASP
        cwe_html = ""
        if v.get("cwe"):
            cwe_html = f'<div class="meta-item"><strong>CWE:</strong> {html.escape(str(v.get("cwe", "")))}&nbsp;|&nbsp;<strong>OWASP:</strong> {html.escape(str(v.get("owasp", "")))}</div>'

        # Remediation
        rem_html = ""
        if v.get("remediation_steps"):
            steps = v.get("remediation_steps", [])[:3]
            li = "".join(f"<li>{html.escape(s)}</li>" for s in steps)
            rem_html = f'<div class="remediation-box"><strong>Remediation:</strong><ol>{li}</ol></div>'

        # PoC
        poc_html = ""
        poc = v.get("poc")
        if isinstance(poc, dict):
            curl_cmd = html.escape(poc.get("curl_command", ""))
            steps = poc.get("reproduction_steps", [])
            steps_li = "".join(f"<li>{html.escape(s)}</li>" for s in steps)
            expected = html.escape(poc.get("expected_behavior", ""))
            actual = html.escape(poc.get("actual_behavior", ""))[:300]
            impact = html.escape(poc.get("impact", ""))
            verification = html.escape(poc.get("verification", ""))
            html_poc_code = html.escape(poc.get("html_poc", ""))

            poc_html = f'''
            <details class="poc-section">
                <summary>PROOF OF CONCEPT</summary>
                <div class="code-block"><pre>{curl_cmd}</pre></div>
                <div class="poc-steps"><strong>Reproduction:</strong><ol>{steps_li}</ol></div>
                <div class="poc-compare">
                    <div class="poc-expected"><strong>EXPECTED:</strong><p>{expected}</p></div>
                    <div class="poc-actual"><strong>ACTUAL:</strong><p>{actual}</p></div>
                </div>
                {"<div class='poc-impact'><strong>IMPACT:</strong> " + impact + "</div>" if impact else ""}
                {"<div class='poc-verify'><strong>VERIFY:</strong> " + verification + "</div>" if verification else ""}
                {"<div class='poc-htmlpoc'><strong>HTML PoC:</strong><div class='code-block'><pre>" + html_poc_code + "</pre></div></div>" if html_poc_code else ""}
            </details>'''

        # Chains (special rendering)
        if v.get("type") in ("exploitation_chains", "ai_chain_analysis"):
            return self._render_chain_card(v, idx)

        # Fingerprint (special rendering)
        if v.get("type") == "target_fingerprint":
            return self._render_fingerprint_card(v, idx)

        return f'''
        <div class="vuln-card" data-severity="{v_sev}" data-group="{v_group}" data-idx="{idx}">
            <div class="vuln-header">
                <div class="vuln-left">
                    <span class="vuln-idx">#{idx + 1}</span>
                    <span class="vuln-type">{v_type}</span>
                    {f'<span class="method-badge">{v_method}</span>' if v_method else ''}
                </div>
                <div class="vuln-right">
                    <span class="severity-badge sev-{v_sev}">{v_sev}</span>
                </div>
            </div>
            <div class="meta-grid">
                <div class="meta-item"><strong>URL:</strong> <span class="url-text">{v_url}</span></div>
                {f'<div class="meta-item"><strong>Param:</strong> {v_param}</div>' if v_param else ''}
                {f'<div class="meta-item"><strong>Payload:</strong> <code>{v_payload}</code></div>' if v_payload else ''}
                {f'<div class="meta-item"><strong>Scanner:</strong> {v_scanner}</div>' if v_scanner else ''}
                {cvss_html}
                {cwe_html}
            </div>
            {f'<div class="description">{v_desc}</div>' if v_desc else ''}
            {f'<details class="evidence-section"><summary>Evidence</summary><div class="code-block"><pre>{v_evid}</pre></div></details>' if v_evid else ''}
            {poc_html}
            {rem_html}
        </div>'''

    def _render_chain_card(self, v: Dict, idx: int) -> str:
        v_type = html.escape(str(v.get('type', '')))
        v_sev = self._get_severity(v)
        v_group = html.escape(self._get_type_group(v))
        chains = v.get('chains', [])
        chain_count = v.get('chain_count', len(chains))

        chains_html = ""
        for c in chains:
            cname = html.escape(str(c.get('chain_name', c.get('name', '?'))))
            csev = html.escape(str(c.get('severity', '')))
            cconf = c.get('confidence', 0)
            cimpact = html.escape(str(c.get('final_impact', c.get('impact', ''))))
            steps_html = ""
            for s in c.get('steps', []):
                saction = html.escape(str(s.get('action', '')))
                svuln = html.escape(str(s.get('vuln_type', '')))
                steps_html += f"<li><strong>{svuln}</strong>: {saction}</li>"
            chains_html += f'''
            <div class="chain-item">
                <div class="chain-name">{cname} <span class="severity-badge sev-{csev}">{csev}</span></div>
                <ol class="chain-steps">{steps_html}</ol>
                <div class="chain-impact">{cimpact}</div>
            </div>'''

        return f'''
        <div class="vuln-card chain-card" data-severity="{v_sev}" data-group="{v_group}" data-idx="{idx}">
            <div class="vuln-header">
                <div class="vuln-left"><span class="vuln-idx">#{idx+1}</span><span class="vuln-type">{v_type}</span></div>
                <div class="vuln-right"><span class="severity-badge sev-{v_sev}">{v_sev}</span><span class="badge">{chain_count} chains</span></div>
            </div>
            {chains_html}
        </div>'''

    def _render_fingerprint_card(self, v: Dict, idx: int) -> str:
        fp = v.get('fingerprint', {})
        missing = v.get('missing_security_headers', [])
        v_group = html.escape(self._get_type_group(v))

        fp_rows = ""
        for key in ('web_server', 'programming_language', 'waf_detected', 'waf_name', 'api_type', 'cms'):
            val = fp.get(key)
            if val is not None:
                fp_rows += f"<tr><td><strong>{html.escape(key)}</strong></td><td>{html.escape(str(val))}</td></tr>"

        missing_html = ", ".join(f"<code>{html.escape(h)}</code>" for h in missing) if missing else "None"

        return f'''
        <div class="vuln-card fp-card" data-severity="info" data-group="{v_group}" data-idx="{idx}">
            <div class="vuln-header">
                <div class="vuln-left"><span class="vuln-idx">#{idx+1}</span><span class="vuln-type">Target Fingerprint</span></div>
                <div class="vuln-right"><span class="severity-badge sev-info">info</span></div>
            </div>
            <table class="fp-table">{fp_rows}</table>
            <div class="missing-headers"><strong>Missing Security Headers:</strong><br>{missing_html}</div>
        </div>'''

    def _render_ai_intelligence_section(self, cortex_summary: Dict[str, Any]) -> str:
        if not cortex_summary or not isinstance(cortex_summary.get("cortex"), dict):
            return ""

        cortex = cortex_summary["cortex"]
        metrics = cortex.get("metrics", {})
        narrative = cortex.get("narrative", {})
        traces = cortex.get("traces", {})
        events = traces.get("events", [])
        raw_findings = int(metrics.get("raw_findings", 0) or 0)
        validated_findings = int(metrics.get("validated_findings", 0) or 0)
        false_positives = int(metrics.get("false_positives", 0) or 0)
        duplicates_removed = int(metrics.get("duplicates_removed", 0) or 0)
        noise_reduction = float(metrics.get("noise_reduction_percent", 0) or 0)
        kept_percent = round((validated_findings / max(1, raw_findings)) * 100.0, 1)
        dropped_percent = round(100.0 - kept_percent, 1)

        risk_rows = ""
        for row in narrative.get("risk_matrix", [])[:8]:
            risk_rows += (
                "<tr>"
                f"<td>{html.escape(str(row.get('category', '')))}</td>"
                f"<td>{html.escape(str(row.get('likelihood', '')))}</td>"
                f"<td>{html.escape(str(row.get('impact', '')))}</td>"
                f"<td>{html.escape(str(row.get('rationale', '')))}</td>"
                "</tr>"
            )

        stories_html = ""
        for story in narrative.get("attack_narratives", [])[:8]:
            stories_html += (
                '<div class="ai-story">'
                f"<strong>{html.escape(str(story.get('title', 'Attack Narrative')))}</strong>"
                f"<p>{html.escape(str(story.get('story', '')))}</p>"
                f"<p><em>Impact:</em> {html.escape(str(story.get('business_impact', '')))}</p>"
                "</div>"
            )

        roadmap_items = "".join(
            f"<li>{html.escape(str(item))}</li>"
            for item in narrative.get("remediation_roadmap", [])[:10]
        )

        total_reduced = false_positives + duplicates_removed
        validated_ratio = round((validated_findings / max(1, raw_findings)) * 100.0, 1)
        dismissed_ratio = round(100.0 - validated_ratio, 1)
        roadmap_preview = narrative.get("remediation_roadmap", [])[:4]
        if not roadmap_preview:
            roadmap_preview = [
                "Patch critical input-handling and command execution sinks first.",
                "Enforce strict authorization checks on object-level endpoints.",
                "Add anti-CSRF controls on state-changing actions.",
                "Add regression security tests for fixed vulnerabilities.",
            ]
        roadmap_preview_html = "".join(
            f"<li>{html.escape(str(item))}</li>" for item in roadmap_preview
        )

        trace_lines = "".join(
            "<li>"
            f"<code>[{html.escape(str(e.get('phase', '')))}|{html.escape(str(e.get('kind', '')))}]</code> "
            f"{html.escape(str(e.get('text', '')))}"
            "</li>"
            for e in events[:120]
        )

        return f"""
        <section class="ai-intel">
            <h2>AI Intelligence</h2>
            <div class="judge-mode-grid">
                <div class="judge-card">
                    <h3>Validation Outcome</h3>
                    <ul>
                        <li><strong>Input findings:</strong> {raw_findings}</li>
                        <li><strong>Validated findings:</strong> {validated_findings} ({validated_ratio}%)</li>
                        <li><strong>False positives removed:</strong> {false_positives}</li>
                        <li><strong>Duplicates collapsed:</strong> {duplicates_removed}</li>
                        <li><strong>Total reduction:</strong> {total_reduced} ({dismissed_ratio}%)</li>
                    </ul>
                </div>
                <div class="judge-card">
                    <h3>Prioritized Next Actions</h3>
                    <ol>{roadmap_preview_html}</ol>
                </div>
                <div class="judge-card">
                    <h3>Runtime Diagnostics</h3>
                    <div class="fp-bars">
                        <div class="fp-row"><span>Raw</span><div class="fp-bar"><div class="fp-fill fp-raw" style="width:100%"></div></div><strong>{raw_findings}</strong></div>
                        <div class="fp-row"><span>Validated</span><div class="fp-bar"><div class="fp-fill fp-kept" style="width:{kept_percent}%"></div></div><strong>{validated_findings}</strong></div>
                        <div class="fp-row"><span>Dropped</span><div class="fp-bar"><div class="fp-fill fp-drop" style="width:{dropped_percent}%"></div></div><strong>{false_positives + duplicates_removed}</strong></div>
                    </div>
                    <ul>
                        <li><strong>Noise reduction:</strong> {noise_reduction}%</li>
                        <li><strong>Trace events captured:</strong> {len(events)}</li>
                        <li><strong>Autonomous agent steps:</strong> {cortex.get("agent_steps", 0)}</li>
                        <li><strong>Narratives generated:</strong> {len(narrative.get("attack_narratives", []))}</li>
                    </ul>
                </div>
            </div>
            <div class="ai-metrics">
                <div><strong>Raw Findings:</strong> {raw_findings}</div>
                <div><strong>Validated Findings:</strong> {validated_findings}</div>
                <div><strong>False Positives:</strong> {false_positives}</div>
                <div><strong>Duplicates Removed:</strong> {duplicates_removed}</div>
                <div><strong>Noise Reduction:</strong> {noise_reduction}%</div>
                <div><strong>Agent Steps:</strong> {cortex.get("agent_steps", 0)}</div>
            </div>
            <div class="ai-summary">
                <h3>Executive Summary</h3>
                <p>{html.escape(str(narrative.get("executive_summary", "")))}</p>
            </div>
            {'<div class="ai-risk"><h3>Risk Matrix</h3><table><thead><tr><th>Category</th><th>Likelihood</th><th>Impact</th><th>Rationale</th></tr></thead><tbody>' + risk_rows + '</tbody></table></div>' if risk_rows else ''}
            {'<div class="ai-stories"><h3>Attack Narratives</h3>' + stories_html + '</div>' if stories_html else ''}
            {'<div class="ai-roadmap"><h3>Remediation Roadmap</h3><ol>' + roadmap_items + '</ol></div>' if roadmap_items else ''}
            {'<details class="ai-traces"><summary>Reasoning Traces (' + str(len(events)) + ' events)</summary><ol>' + trace_lines + '</ol></details>' if trace_lines else ''}
        </section>
        """

    def _build_html_shell(self, target, total, sev_counts, filter_btns, cards_html, ai_section_html: str) -> str:
        return f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>V-8 Audit Report — {html.escape(target)}</title>
    <link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=Inter:wght@300;400;600;700&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">
    <style>
        :root {{
            --bg: #0a0518; --glass: rgba(255,255,255,0.03); --border: rgba(255,255,255,0.1);
            --purple: #9d50bb; --cyan: #00d4ff; --text: #f0f0f0; --dim: rgba(255,255,255,0.6);
            --critical: #ff2d55; --high: #ff9500; --medium: #ffcc00; --low: #34c759; --info: #007aff;
        }}
        * {{ margin:0; padding:0; box-sizing:border-box; }}
        body {{ font-family:'Inter',sans-serif; background:var(--bg); color:var(--text); line-height:1.6; padding:30px 16px; }}
        .bg-mesh {{ position:fixed; inset:0; background:
            radial-gradient(circle at 10% 20%, rgba(157,80,187,0.1) 0%, transparent 40%),
            radial-gradient(circle at 90% 80%, rgba(0,212,255,0.1) 0%, transparent 40%),
            var(--bg); z-index:-1; }}
        .container {{ max-width:1200px; margin:0 auto; }}
        .ai-intel {{ margin-bottom:22px; background:var(--glass); border:1px solid var(--border); border-radius:16px; padding:20px; }}
        .ai-intel h2 {{ font-family:'Orbitron',sans-serif; color:var(--cyan); margin-bottom:10px; }}
        .ai-intel h3 {{ margin-top:12px; margin-bottom:8px; color:var(--text); }}
        .judge-mode-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(280px,1fr)); gap:12px; margin-bottom:14px; }}
        .judge-card {{ border:1px solid var(--border); border-radius:12px; padding:12px; background:rgba(255,255,255,0.02); }}
        .judge-card ol, .judge-card ul {{ margin-left:18px; color:var(--dim); font-size:0.9rem; }}
        .judge-note {{ color:var(--dim); font-size:0.85rem; margin-top:8px; }}
        .fp-bars {{ display:flex; flex-direction:column; gap:8px; margin-top:8px; }}
        .fp-row {{ display:grid; grid-template-columns:68px 1fr 52px; gap:8px; align-items:center; font-size:0.85rem; color:var(--dim); }}
        .fp-bar {{ height:10px; border-radius:999px; background:rgba(255,255,255,0.08); overflow:hidden; }}
        .fp-fill {{ height:100%; border-radius:999px; }}
        .fp-raw {{ background:var(--info); }}
        .fp-kept {{ background:var(--low); }}
        .fp-drop {{ background:var(--critical); }}
        .ai-metrics {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:8px; font-size:0.9rem; color:var(--dim); }}
        .ai-summary p {{ color:var(--dim); }}
        .ai-risk table {{ width:100%; border-collapse:collapse; font-size:0.85rem; }}
        .ai-risk th, .ai-risk td {{ border-bottom:1px solid var(--border); padding:8px; text-align:left; }}
        .ai-stories {{ display:grid; grid-template-columns:1fr; gap:10px; }}
        .ai-story {{ border:1px solid var(--border); border-radius:10px; padding:10px; background:rgba(255,255,255,0.02); }}
        .ai-story p {{ color:var(--dim); font-size:0.9rem; margin-top:5px; }}
        .ai-roadmap ol {{ margin-left:20px; color:var(--dim); }}
        .ai-traces ol {{ margin-left:20px; color:var(--dim); max-height:320px; overflow:auto; }}
        .ai-traces code {{ color:var(--cyan); }}

        /* Header */
        header {{ text-align:center; margin-bottom:40px; padding:36px; background:var(--glass); border:1px solid var(--border); border-radius:20px; }}
        .logo {{ font-family:'Orbitron',sans-serif; font-size:2.8rem; font-weight:900;
            background:linear-gradient(135deg,var(--cyan),var(--purple)); -webkit-background-clip:text; -webkit-text-fill-color:transparent; }}
        .subtitle {{ font-size:1rem; color:var(--dim); letter-spacing:2px; text-transform:uppercase; margin-top:4px; }}
        .target-info {{ margin-top:16px; color:var(--dim); font-size:0.95rem; }}
        .target-info span {{ color:var(--cyan); font-weight:600; }}

        /* Summary */
        .summary {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:16px; margin-bottom:32px; }}
        .stat {{ background:var(--glass); border:1px solid var(--border); padding:20px; border-radius:16px; text-align:center; transition:transform .2s; }}
        .stat:hover {{ transform:translateY(-3px); }}
        .stat .val {{ font-family:'Orbitron',sans-serif; font-size:2.2rem; font-weight:700; display:block; }}
        .stat .lbl {{ color:var(--dim); font-size:0.8rem; text-transform:uppercase; letter-spacing:1px; }}
        .stat-critical {{ border-bottom:3px solid var(--critical); }}
        .stat-critical .val {{ color:var(--critical); }}
        .stat-high {{ border-bottom:3px solid var(--high); }}
        .stat-high .val {{ color:var(--high); }}
        .stat-medium {{ border-bottom:3px solid var(--medium); }}
        .stat-medium .val {{ color:var(--medium); }}
        .stat-low {{ border-bottom:3px solid var(--low); }}
        .stat-low .val {{ color:var(--low); }}
        .stat-total {{ border-bottom:3px solid var(--cyan); }}
        .stat-total .val {{ color:var(--cyan); }}

        /* Toolbar */
        .toolbar {{ display:flex; flex-wrap:wrap; gap:8px; margin-bottom:24px; padding:16px; background:var(--glass); border:1px solid var(--border); border-radius:14px; align-items:center; }}
        .toolbar-label {{ font-family:'Orbitron',sans-serif; font-size:0.75rem; color:var(--dim); text-transform:uppercase; letter-spacing:1px; margin-right:8px; }}
        .filter-btn {{ background:rgba(255,255,255,0.05); border:1px solid var(--border); color:var(--dim); padding:6px 14px; border-radius:20px;
            font-size:0.8rem; cursor:pointer; transition:all .2s; white-space:nowrap; font-family:'Inter',sans-serif; }}
        .filter-btn:hover {{ border-color:var(--cyan); color:var(--text); }}
        .filter-btn.active {{ background:rgba(0,212,255,0.15); border-color:var(--cyan); color:var(--cyan); }}
        .filter-btn .badge {{ background:rgba(255,255,255,0.1); padding:2px 7px; border-radius:10px; font-size:0.7rem; margin-left:4px; }}
        .view-btn {{ background:rgba(157,80,187,0.15); border:1px solid var(--purple); color:var(--purple); padding:6px 14px;
            border-radius:20px; font-size:0.8rem; cursor:pointer; transition:all .2s; font-family:'Inter',sans-serif; }}
        .view-btn:hover, .view-btn.active {{ background:rgba(157,80,187,0.3); color:var(--text); }}

        /* Group header (shown when grouped) */
        .group-header {{ font-family:'Orbitron',sans-serif; font-size:1.1rem; color:var(--cyan); margin:28px 0 12px 0;
            padding:12px 20px; background:var(--glass); border:1px solid var(--border); border-radius:12px;
            display:none; cursor:pointer; user-select:none; }}
        .group-header .count {{ color:var(--dim); font-size:0.8rem; margin-left:8px; font-family:'Inter',sans-serif; }}
        .group-header:hover {{ border-color:var(--cyan); }}
        .grouped .group-header {{ display:flex; align-items:center; justify-content:space-between; }}
        .group-header .arrow {{ transition:transform .2s; }}
        .group-header.collapsed .arrow {{ transform:rotate(-90deg); }}
        .group-header.collapsed + .group-cards {{ display:none; }}

        /* Cards */
        .vuln-list {{ display:flex; flex-direction:column; gap:16px; }}
        .vuln-card {{ background:var(--glass); border:1px solid var(--border); border-radius:16px; padding:24px; position:relative; overflow:hidden; transition:opacity .3s, transform .3s; }}
        .vuln-card.hidden {{ display:none; }}
        .vuln-header {{ display:flex; justify-content:space-between; align-items:center; margin-bottom:16px; padding-bottom:12px; border-bottom:1px solid var(--border); }}
        .vuln-left {{ display:flex; align-items:center; gap:10px; }}
        .vuln-idx {{ font-family:'Orbitron',sans-serif; font-size:0.8rem; color:var(--dim); }}
        .vuln-type {{ font-family:'Orbitron',sans-serif; font-size:1.1rem; font-weight:700; }}
        .vuln-right {{ display:flex; align-items:center; gap:8px; }}
        .severity-badge {{ padding:4px 14px; border-radius:20px; font-size:0.75rem; font-weight:700; text-transform:uppercase; letter-spacing:1px; }}
        .sev-critical {{ background:rgba(255,45,85,0.15); color:var(--critical); border:1px solid var(--critical); }}
        .sev-high {{ background:rgba(255,149,0,0.15); color:var(--high); border:1px solid var(--high); }}
        .sev-medium {{ background:rgba(255,204,0,0.15); color:var(--medium); border:1px solid var(--medium); }}
        .sev-low {{ background:rgba(52,199,89,0.15); color:var(--low); border:1px solid var(--low); }}
        .sev-info {{ background:rgba(0,122,255,0.15); color:var(--info); border:1px solid var(--info); }}
        .method-badge {{ background:rgba(157,80,187,0.2); color:var(--purple); padding:2px 8px; border-radius:8px; font-size:0.7rem; font-weight:600; }}

        .meta-grid {{ display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-bottom:14px; font-size:0.9rem; }}
        .meta-item strong {{ color:var(--cyan); margin-right:4px; }}
        .meta-item code {{ font-family:'JetBrains Mono',monospace; font-size:0.8rem; color:#88eeff; background:rgba(0,0,0,0.3); padding:2px 6px; border-radius:4px; }}
        .url-text {{ word-break:break-all; }}
        .cvss-vec {{ font-size:0.7rem !important; color:var(--dim) !important; }}
        .description {{ color:var(--dim); margin-bottom:12px; font-size:0.9rem; }}

        details {{ margin-top:12px; }}
        details summary {{ cursor:pointer; font-family:'Orbitron',sans-serif; font-size:0.8rem; color:var(--cyan); letter-spacing:1px; padding:8px 0; }}
        .code-block {{ background:rgba(0,0,0,0.4); border:1px solid var(--border); border-radius:10px; padding:16px; font-family:'JetBrains Mono',monospace;
            font-size:0.8rem; color:#88eeff; overflow-x:auto; margin-top:8px; }}
        .code-block pre {{ white-space:pre-wrap; word-break:break-all; }}

        /* PoC */
        .poc-section summary {{ color:var(--critical); }}
        .poc-steps {{ margin-top:10px; }}
        .poc-steps ol {{ margin:6px 0 0 16px; color:var(--dim); font-size:0.85rem; }}
        .poc-compare {{ display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-top:10px; }}
        .poc-expected {{ padding:10px; background:rgba(52,199,89,0.05); border-radius:8px; border:1px solid rgba(52,199,89,0.15); font-size:0.85rem; }}
        .poc-expected strong {{ color:var(--low); font-size:0.75rem; }}
        .poc-expected p {{ color:var(--dim); margin-top:4px; }}
        .poc-actual {{ padding:10px; background:rgba(255,45,85,0.05); border-radius:8px; border:1px solid rgba(255,45,85,0.15); font-size:0.85rem; }}
        .poc-actual strong {{ color:var(--critical); font-size:0.75rem; }}
        .poc-actual p {{ color:var(--dim); margin-top:4px; }}
        .poc-impact {{ margin-top:8px; color:var(--dim); font-size:0.85rem; }}
        .poc-impact strong {{ color:var(--high); }}
        .poc-verify {{ margin-top:6px; color:var(--dim); font-size:0.85rem; }}
        .poc-verify strong {{ color:var(--info); }}

        /* Remediation */
        .remediation-box {{ margin-top:12px; padding:12px; background:rgba(0,212,255,0.04); border-radius:10px; border:1px solid rgba(0,212,255,0.12); }}
        .remediation-box strong {{ color:var(--cyan); font-size:0.85rem; }}
        .remediation-box ol {{ margin:6px 0 0 16px; color:var(--dim); font-size:0.85rem; }}

        /* Chains */
        .chain-item {{ margin:12px 0; padding:14px; background:rgba(255,255,255,0.02); border-radius:10px; border:1px solid var(--border); }}
        .chain-name {{ font-weight:700; margin-bottom:8px; display:flex; align-items:center; gap:8px; }}
        .chain-steps {{ margin:8px 0 8px 16px; color:var(--dim); font-size:0.85rem; }}
        .chain-impact {{ color:var(--dim); font-size:0.85rem; font-style:italic; }}

        /* Fingerprint */
        .fp-table {{ width:100%; border-collapse:collapse; font-size:0.9rem; }}
        .fp-table td {{ padding:6px 10px; border-bottom:1px solid var(--border); }}
        .fp-table strong {{ color:var(--cyan); }}
        .missing-headers {{ margin-top:12px; font-size:0.85rem; }}
        .missing-headers code {{ background:rgba(255,45,85,0.1); color:var(--critical); padding:2px 6px; border-radius:4px; font-size:0.75rem; margin:2px; display:inline-block; }}

        /* Footer */
        footer {{ text-align:center; margin-top:60px; padding:30px; color:var(--dim); font-size:0.85rem; border-top:1px solid var(--border); }}
        footer .ft-logo {{ font-family:'Orbitron',sans-serif; margin-bottom:6px; }}

        @media (max-width:768px) {{
            .meta-grid {{ grid-template-columns:1fr; }}
            .poc-compare {{ grid-template-columns:1fr; }}
            .logo {{ font-size:2rem; }}
        }}
    </style>
</head>
<body>
    <div class="bg-mesh"></div>
    <div class="container">
        <header>
            <div class="logo">V-8 SCANNER</div>
            <div class="subtitle">Security Audit Report</div>
            <div class="target-info">
                Target: <span>{html.escape(target)}</span> &nbsp;|&nbsp;
                Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
            </div>
        </header>

        <div class="summary">
            <div class="stat stat-total"><span class="val">{total}</span><span class="lbl">Total</span></div>
            <div class="stat stat-critical"><span class="val">{sev_counts.get("critical",0)}</span><span class="lbl">Critical</span></div>
            <div class="stat stat-high"><span class="val">{sev_counts.get("high",0)}</span><span class="lbl">High</span></div>
            <div class="stat stat-medium"><span class="val">{sev_counts.get("medium",0)}</span><span class="lbl">Medium</span></div>
            <div class="stat stat-low"><span class="val">{sev_counts.get("low",0) + sev_counts.get("info",0)}</span><span class="lbl">Low / Info</span></div>
        </div>
        {ai_section_html}

        <div class="toolbar">
            <span class="toolbar-label">Group by type:</span>
            <button class="view-btn" id="groupToggle" onclick="toggleGroupView()">Enable Grouping</button>
            <span class="toolbar-label" style="margin-left:12px;">Filter:</span>
            <button class="filter-btn active" data-group="ALL" onclick="filterAll(this)">All <span class="badge">{total}</span></button>
            {filter_btns}
        </div>

        <div class="vuln-list" id="vulnList">
            {cards_html}
        </div>

        <footer>
            <div class="ft-logo">V-8 SCANNER</div>
            <p>&copy; 2026 V-8 Security Research &mdash; Super Sec Engineer Edition</p>
        </footer>
    </div>

    <script>
    // ── Filter by type ──
    function filterAll(btn) {{
        document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        document.querySelectorAll('.vuln-card').forEach(c => c.classList.remove('hidden'));
        document.querySelectorAll('.group-header').forEach(h => h.style.display = document.getElementById('vulnList').classList.contains('grouped') ? 'flex' : 'none');
    }}

    function toggleGroup(btn) {{
        const group = btn.dataset.group;
        const allBtns = document.querySelectorAll('.filter-btn');
        const isActive = btn.classList.contains('active');

        allBtns.forEach(b => b.classList.remove('active'));

        if (isActive) {{
            // Deselect — show all
            document.querySelector('[data-group="ALL"]').classList.add('active');
            document.querySelectorAll('.vuln-card').forEach(c => c.classList.remove('hidden'));
            document.querySelectorAll('.group-header').forEach(h => {{
                h.style.display = document.getElementById('vulnList').classList.contains('grouped') ? 'flex' : 'none';
            }});
        }} else {{
            btn.classList.add('active');
            document.querySelectorAll('.vuln-card').forEach(c => {{
                c.classList.toggle('hidden', c.dataset.group !== group);
            }});
            document.querySelectorAll('.group-header').forEach(h => {{
                h.style.display = (h.dataset.group === group || !document.getElementById('vulnList').classList.contains('grouped')) ? (document.getElementById('vulnList').classList.contains('grouped') ? 'flex' : 'none') : 'none';
            }});
        }}
    }}

    // ── Group view toggle ──
    let grouped = false;
    function toggleGroupView() {{
        grouped = !grouped;
        const list = document.getElementById('vulnList');
        const btn = document.getElementById('groupToggle');

        if (grouped) {{
            list.classList.add('grouped');
            btn.classList.add('active');
            btn.textContent = 'Disable Grouping';
            buildGroups();
        }} else {{
            list.classList.remove('grouped');
            btn.classList.remove('active');
            btn.textContent = 'Enable Grouping';
            removeGroups();
        }}
    }}

    function buildGroups() {{
        removeGroups();
        const list = document.getElementById('vulnList');
        const cards = Array.from(list.querySelectorAll('.vuln-card'));
        const groups = {{}};

        cards.forEach(c => {{
            const g = c.dataset.group || 'Other';
            if (!groups[g]) groups[g] = [];
            groups[g].push(c);
        }});

        // Clear and rebuild with group headers
        list.innerHTML = '';
        const sevOrder = ['critical','high','medium','low','info'];

        // Sort groups by highest severity in group
        const sortedGroups = Object.entries(groups).sort((a, b) => {{
            const aMin = Math.min(...a[1].map(c => sevOrder.indexOf(c.dataset.severity)));
            const bMin = Math.min(...b[1].map(c => sevOrder.indexOf(c.dataset.severity)));
            return aMin - bMin;
        }});

        for (const [gname, gcards] of sortedGroups) {{
            const header = document.createElement('div');
            header.className = 'group-header';
            header.dataset.group = gname;
            header.innerHTML = '<span>' + gname + '<span class="count">(' + gcards.length + ' findings)</span></span><span class="arrow">&#9660;</span>';
            header.onclick = function() {{
                this.classList.toggle('collapsed');
            }};
            list.appendChild(header);

            const wrapper = document.createElement('div');
            wrapper.className = 'group-cards';
            gcards.forEach(c => wrapper.appendChild(c));
            list.appendChild(wrapper);
        }}

        // Apply current filter
        const activeFilter = document.querySelector('.filter-btn.active');
        if (activeFilter && activeFilter.dataset.group !== 'ALL') {{
            toggleGroup(activeFilter);
        }}
    }}

    function removeGroups() {{
        const list = document.getElementById('vulnList');
        const cards = Array.from(list.querySelectorAll('.vuln-card'));
        // Remove group headers and wrappers
        list.querySelectorAll('.group-header, .group-cards').forEach(el => {{
            if (el.classList.contains('group-cards')) {{
                while (el.firstChild) list.appendChild(el.firstChild);
            }}
            el.remove();
        }});
        // Re-sort by severity
        const sevOrder = ['critical','high','medium','low','info'];
        const sorted = Array.from(list.querySelectorAll('.vuln-card')).sort((a, b) => {{
            return sevOrder.indexOf(a.dataset.severity) - sevOrder.indexOf(b.dataset.severity);
        }});
        sorted.forEach(c => list.appendChild(c));
    }}
    </script>
</body>
</html>'''

    def save_summary(self, results: List[Vulnerability]) -> None:
        """Print a summary to the logs/console."""
        severity_counts = {}
        for v in results:
            severity_counts[v.severity] = severity_counts.get(v.severity, 0) + 1
        logger.info("=== SCAN COMPLETE ===")
        logger.info(f"Total Findings: {len(results)}")
        for sev, count in severity_counts.items():
            logger.info(f"  {sev}: {count}")
