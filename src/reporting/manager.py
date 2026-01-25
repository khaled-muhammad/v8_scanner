import json
import logging
import os
import html
from datetime import datetime
from typing import List, Dict, Any
from src.core.scanner_base import Vulnerability

logger = logging.getLogger(__name__)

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
            with open(filepath, 'w') as f:
                json.dump(data, f, indent=4)
            logger.info(f"[Reporter] JSON Results saved to {filepath}")
            
            # Auto-generate HTML as well
            self.generate_html_report(results, target, filename.replace(".json", ".html"))
            
            return filepath
        except Exception as e:
            logger.error(f"[Reporter] Failed to save JSON report: {e}")
            return ""

    def generate_html_report(self, results: List[Vulnerability], target: str, filename: str) -> str:
        """
        Generate a professional high-end V-8 themed HTML report.
        """
        filepath = os.path.join(self.output_dir, filename)
        
        # Calculate statistics
        severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for v in results:
            if isinstance(v, dict):
                sev = v.get('severity', 'Info').capitalize()
            else:
                sev = v.severity.capitalize()
            
            if sev in severity_counts:
                severity_counts[sev] += 1
            else:
                severity_counts["Info"] += 1

        html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>V-8 Titan Audit Report - {target}</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=Inter:wght@300;400;600;700&display=swap" rel="stylesheet">
    <script src="https://unpkg.com/lucide@latest"></script>
    <style>
        :root {{
            --bg-dark: #0a0518;
            --primary-purple: #9d50bb;
            --secondary-cyan: #00d4ff;
            --glass-bg: rgba(255, 255, 255, 0.03);
            --glass-border: rgba(255, 255, 255, 0.1);
            --text-main: #f0f0f0;
            --text-dim: rgba(255, 255, 255, 0.6);
            --critical: #ff2d55;
            --high: #ff9500;
            --medium: #ffcc00;
            --low: #34c759;
            --info: #007aff;
        }}

        * {{ margin: 0; padding: 0; box-sizing: border-box; }}

        body {{
            font-family: 'Inter', sans-serif;
            background-color: var(--bg-dark);
            color: var(--text-main);
            line-height: 1.6;
            padding: 40px 20px;
        }}

        .bg-mesh {{
            position: fixed;
            top: 0; left: 0; width: 100%; height: 100%;
            background: radial-gradient(circle at 10% 20%, rgba(157, 80, 187, 0.1) 0%, transparent 40%),
                        radial-gradient(circle at 90% 80%, rgba(0, 212, 255, 0.1) 0%, transparent 40%),
                        #0a0518;
            z-index: -1;
        }}

        .report-container {{
            max-width: 1200px;
            margin: 0 auto;
        }}

        header {{
            text-align: center;
            margin-bottom: 60px;
            padding: 40px;
            background: var(--glass-bg);
            border: 1px solid var(--glass-border);
            border-radius: 24px;
            backdrop-filter: blur(10px);
        }}

        .logo-text {{
            font-family: 'Orbitron', sans-serif;
            font-size: 3rem;
            font-weight: 900;
            background: linear-gradient(135deg, var(--secondary-cyan), var(--primary-purple));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 10px;
        }}

        .report-subtitle {{
            font-size: 1.2rem;
            color: var(--text-dim);
            letter-spacing: 2px;
            text-transform: uppercase;
        }}

        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 40px;
        }}

        .stat-card {{
            background: var(--glass-bg);
            border: 1px solid var(--glass-border);
            padding: 24px;
            border-radius: 20px;
            text-align: center;
            transition: transform 0.3s;
        }}

        .stat-card:hover {{ transform: translateY(-5px); }}

        .stat-card .value {{
            font-family: 'Orbitron', sans-serif;
            font-size: 2.5rem;
            font-weight: 700;
            display: block;
            margin-bottom: 5px;
        }}

        .stat-card .label {{
            color: var(--text-dim);
            font-size: 0.9rem;
            text-transform: uppercase;
        }}

        .stat-critical {{ border-bottom: 4px solid var(--critical); }}
        .stat-high {{ border-bottom: 4px solid var(--high); }}
        .stat-medium {{ border-bottom: 4px solid var(--medium); }}
        .stat-low {{ border-bottom: 4px solid var(--low); }}

        .vuln-list {{
            display: flex;
            flex-direction: column;
            gap: 20px;
        }}

        .vuln-card {{
            background: var(--glass-bg);
            border: 1px solid var(--glass-border);
            border-radius: 20px;
            padding: 30px;
            position: relative;
            overflow: hidden;
            backdrop-filter: blur(5px);
        }}

        .vuln-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 20px;
            padding-bottom: 15px;
            border-bottom: 1px solid var(--glass-border);
        }}

        .vuln-type {{
            font-family: 'Orbitron', sans-serif;
            font-size: 1.4rem;
            font-weight: 700;
            color: var(--text-main);
        }}

        .severity-badge {{
            padding: 5px 15px;
            border-radius: 30px;
            font-size: 0.8rem;
            font-weight: 700;
            text-transform: uppercase;
        }}

        .sev-critical {{ background: rgba(255, 45, 85, 0.2); color: var(--critical); border: 1px solid var(--critical); }}
        .sev-high {{ background: rgba(255, 149, 0, 0.2); color: var(--high); border: 1px solid var(--high); }}
        .sev-medium {{ background: rgba(255, 204, 0, 0.2); color: var(--medium); border: 1px solid var(--medium); }}
        .sev-low {{ background: rgba(52, 199, 89, 0.2); color: var(--low); border: 1px solid var(--low); }}

        .meta-grid {{
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 15px;
            margin-bottom: 20px;
        }}

        .meta-item {{ font-size: 0.95rem; }}
        .meta-item strong {{ color: var(--secondary-cyan); margin-right: 5px; }}

        .code-block {{
            background: rgba(0, 0, 0, 0.4);
            border: 1px solid var(--glass-border);
            border-radius: 12px;
            padding: 20px;
            font-family: 'Courier New', monospace;
            font-size: 0.9rem;
            color: #88eeff;
            overflow-x: auto;
            margin-top: 15px;
        }}

        .description {{ color: var(--text-dim); margin-bottom: 15px; }}

        footer {{
            text-align: center;
            margin-top: 80px;
            padding: 40px;
            color: var(--text-dim);
            font-size: 0.9rem;
            border-top: 1px solid var(--glass-border);
        }}

        .no-results {{
            text-align: center;
            padding: 100px;
            background: var(--glass-bg);
            border-radius: 24px;
            font-size: 1.5rem;
            color: var(--low);
        }}
    </style>
</head>
<body>
    <div class="bg-mesh"></div>
    <div class="report-container">
        <header>
            <div class="logo-text">V8 SCANNER</div>
            <div class="report-subtitle">Vulnerability Audit Report</div>
            <div style="margin-top: 20px; color: var(--text-dim);">
                Target: <span style="color: var(--secondary-cyan); font-weight: 600;">{target}</span><br>
                Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
            </div>
        </header>

        <div class="summary-grid">
            <div class="stat-card stat-critical">
                <span class="value" style="color: var(--critical);">{severity_counts['Critical']}</span>
                <span class="label">Critical</span>
            </div>
            <div class="stat-card stat-high">
                <span class="value" style="color: var(--high);">{severity_counts['High']}</span>
                <span class="label">High</span>
            </div>
            <div class="stat-card stat-medium">
                <span class="value" style="color: var(--medium);">{severity_counts['Medium']}</span>
                <span class="label">Medium</span>
            </div>
            <div class="stat-card stat-low">
                <span class="value" style="color: var(--low);">{severity_counts['Low'] + severity_counts['Info']}</span>
                <span class="label">Low / Info</span>
            </div>
        </div>

        <div class="vuln-list">
        """
        
        if not results:
            html_content += """
            <div class="no-results">
                <i data-lucide="shield-check" style="width: 48px; height: 48px; margin-bottom: 10px;"></i>
                <p>No vulnerabilities detected. Target system is resilient.</p>
            </div>
            """
        else:
            for v in results:
                # Normalize data
                if isinstance(v, dict):
                    v_type = html.escape(str(v.get('type', 'Unknown')))
                    v_sev = v.get('severity', 'Medium').lower()
                    v_url = html.escape(str(v.get('url', 'N/A')))
                    v_param = html.escape(str(v.get('param', 'N/A')))
                    v_payload = html.escape(str(v.get('payload', 'N/A')))
                    v_desc = html.escape(str(v.get('description', '')))
                    v_evid = html.escape(str(v.get('evidence', '')))
                else:
                    v_type = html.escape(str(v.type))
                    v_sev = v.severity.lower()
                    v_url = html.escape(str(v.url))
                    v_param = html.escape(str(v.param))
                    v_payload = html.escape(str(v.payload))
                    v_desc = html.escape(str(getattr(v, 'description', '')))
                    v_evid = html.escape(str(v.evidence))

                html_content += f"""
            <div class="vuln-card">
                <div class="vuln-header">
                    <div class="vuln-type">{v_type}</div>
                    <div class="severity-badge sev-{v_sev}">{v_sev}</div>
                </div>
                <div class="meta-grid">
                    <div class="meta-item"><strong>URL:</strong> {v_url}</div>
                    <div class="meta-item"><strong>PARAM:</strong> {v_param}</div>
                    <div class="meta-item"><strong>PAYLOAD:</strong> <code>{v_payload}</code></div>
                </div>
                {'<div class="description">' + v_desc + '</div>' if v_desc else ''}
                <div class="code-block">
                    <pre style="white-space: pre-wrap;">{v_evid}</pre>
                </div>
            </div>
                """
            
        html_content += """
        </div>

        <footer>
            <div style="font-family: 'Orbitron', sans-serif; margin-bottom: 10px;">V8 SCANNER ALPHA v1.0</div>
            <p>&copy; 2026 ISEF Security Research Project. All rights reserved.</p>
        </footer>
    </div>
    <script>lucide.createIcons();</script>
</body>
</html>
        """
        
        try:
            with open(filepath, 'w') as f:
                f.write(html_content)
            logger.info(f"[Reporter] HTML Report saved to {filepath}")
            return filepath
        except Exception as e:
            logger.error(f"[Reporter] Failed to save HTML report: {e}")
            return ""

    def save_summary(self, results: List[Vulnerability]) -> None:
        """
        Print a summary to the logs/console.
        """
        severity_counts = {}
        for v in results:
            severity_counts[v.severity] = severity_counts.get(v.severity, 0) + 1
            
        logger.info("=== SCAN COMPLETE ===")
        logger.info(f"Total Findings: {len(results)}")
        for sev, count in severity_counts.items():
            logger.info(f"  {sev}: {count}")
