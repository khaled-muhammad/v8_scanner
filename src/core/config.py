"""
V-8 Scanner -  Configuration (Refactored)

Single Source of Truth - أقل من 250 سطر.
Factory methods في config_loader.py.

Author: V-8 Security Research Team
"""

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from enum import Enum

from src.core.config_loader import (
    config_from_cli, config_from_file, config_from_dict, config_from_env
)


class OutputFormat(Enum):
    JSON = "json"
    HTML = "html"
    SARIF = "sarif"


class TLSFingerprint(Enum):
    CHROME_120 = "chrome120"
    FIREFOX_120 = "firefox120"
    SAFARI_17 = "safari17_0"
    NONE = "none"


@dataclass
class ScannerConfig:
    """Central Configuration - Single Source of Truth."""
    
    # Target
    target_url: str = ""
    
    # Performance
    concurrency: int = 20
    timeout: float = 30.0
    max_retries: int = 3
    
    # Rate Limiting
    requests_per_second: float = 10.0
    rate_limit_min: float = 1.0
    rate_limit_max: float = 50.0
    rate_limit_jitter: float = 0.1
    
    # Evasion
    enable_evasion: bool = True
    adaptive_mode: bool = False  # Enable/Disable the Adaptation Engine
    tls_fingerprint: str = "chrome120"
    evasion_level: int = 3
    verify_ssl: bool = False  # Set to True for production, False for testing
    
    # Scan Modules
    enable_sqli: bool = True
    enable_xss: bool = True
    enable_rce: bool = True
    enable_lfi: bool = True
    enable_ssrf: bool = True
    enable_idor: bool = True
    enable_jwt: bool = True
    enable_csrf: bool = True
    enable_open_redirect: bool = True
    enable_bac: bool = False  # Requires roles_profile.json config
    enable_info_disclosure: bool = True
    
    # Discovery
    enable_crawl: bool = True
    crawl_depth: int = 3
    crawl_max_urls: int = 500
    
    # Static extensions to skip
    static_extensions: Set[str] = field(default_factory=lambda: {
        '.js', '.css', '.png', '.jpg', '.gif', '.svg', '.ico',
        '.woff', '.woff2', '.ttf', '.pdf', '.zip', '.mp4',
    })
    
    # Auth
    auth_header: Optional[str] = None
    auth_cookie: Optional[str] = None
    login_url: Optional[str] = None
    login_data: Optional[Dict[str, str]] = None
    
    # Proxy
    proxy: Optional[str] = None
    
    # Output
    output_format: str = "json"
    output_path: Optional[str] = None
    
    # Logging
    verbose: bool = False
    debug: bool = False
    log_file: Optional[str] = None
    
    # OOB
    oob_provider: str = "local"
    oob_domain: Optional[str] = None
    
    # AI Brain
    enable_ai_brain: bool = False
    ai_provider: Optional[str] = None  # "hackclub", "gemini", "openai", "ollama", or None for auto
    ai_api_key: Optional[str] = None  # API key (Gemini or OpenAI)
    ai_hackclub_key: Optional[str] = None  # Hack Club AI proxy key (env: HACKCLUB_API_KEY)
    ai_model: Optional[str] = None  # Model name override
    ai_ollama_model: str = "llama3.1"
    
    # V-8 Cortex
    enable_cortex: bool = False
    cortex_model: str = "phi3:3.8b"
    cortex_autonomous_steps: int = 30
    cortex_stream_reasoning: bool = True
    
    # Scan Profile
    scan_profile: Optional[str] = None  # quick, standard, deep, stealth, bug_bounty, api
    
    # Standard
    user_agent: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    custom_headers: Dict[str, str] = field(default_factory=dict)
    scan_timeout: float = 3600.0
    wordlist_path: Optional[str] = None  # Path to external wordlist (e.g. rockyou.txt)
    
    # Evidence & Reporting Enhancements
    collect_evidence: bool = True     # Capture request/response pairs for findings
    auto_cvss: bool = True            # Auto-calculate CVSS 3.1 scores
    detect_chains: bool = True        # Detect vulnerability exploitation chains
    enrich_remediation: bool = True   # Attach CWE/OWASP/fix info to findings
    fingerprint_target: bool = True   # Probe target tech stack before scanning
    
    # Factory methods
    @classmethod
    def from_cli(cls, args) -> "ScannerConfig":
        return config_from_cli(cls, args)
    
    @classmethod
    def from_file(cls, path: str) -> "ScannerConfig":
        return config_from_file(cls, path)
    
    @classmethod
    def from_dict(cls, data: Dict) -> "ScannerConfig":
        return config_from_dict(cls, data)
    
    @classmethod
    def from_env(cls) -> "ScannerConfig":
        return config_from_env(cls)
    
    # Utilities
    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        if 'static_extensions' in data:
            data['static_extensions'] = list(data['static_extensions'])
        return data
    
    def save(self, path: str) -> None:
        with open(path, 'w') as f:
            json.dump(self.to_dict(), f, indent=2)
    
    def get_enabled_modules(self) -> List[str]:
        modules = []
        if self.enable_sqli: modules.append("sqli")
        if self.enable_xss: modules.append("xss")
        if self.enable_rce: modules.append("rce")
        if self.enable_lfi: modules.append("lfi")
        if self.enable_ssrf: modules.append("ssrf")
        if self.enable_idor: modules.append("idor")
        if self.enable_jwt: modules.append("jwt")
        if self.enable_csrf: modules.append("csrf")
        if self.enable_open_redirect: modules.append("open_redirect")
        if self.enable_bac: modules.append("bac")
        if self.enable_info_disclosure: modules.append("info_disclosure")
        return modules
    
    def is_static_file(self, url: str) -> bool:
        from urllib.parse import urlparse
        path = urlparse(url).path.lower()
        return any(path.endswith(ext) for ext in self.static_extensions)
    
    def validate(self) -> List[str]:
        errors = []
        if not self.target_url:
            errors.append("target_url is required")
        if self.concurrency < 1:
            errors.append("concurrency must be >= 1")
        if not self.get_enabled_modules():
            errors.append("At least one scan module must be enabled")
        if self.scan_profile:
            valid_profiles = {"quick", "standard", "deep", "stealth", "bug_bounty", "api"}
            if self.scan_profile.lower().replace("-", "_") not in valid_profiles:
                errors.append(f"Invalid scan_profile: {self.scan_profile}. Valid: {', '.join(sorted(valid_profiles))}")
        if self.cortex_autonomous_steps < 0:
            errors.append("cortex_autonomous_steps must be >= 0")
        return errors


# Global config singleton
_default_config: Optional[ScannerConfig] = None


def get_config() -> ScannerConfig:
    global _default_config
    if _default_config is None:
        _default_config = ScannerConfig()
    return _default_config


def set_config(config: ScannerConfig) -> None:
    global _default_config
    _default_config = config


__all__ = [
    "ScannerConfig", "OutputFormat", "TLSFingerprint",
    "get_config", "set_config",
]
