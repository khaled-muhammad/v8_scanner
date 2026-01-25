"""
Context-Aware Payload Selector - Enterprise Grade

Intelligently selects and prioritizes payloads based on detected context.

This is the brain that connects detection to payload selection.

Author: V-8 Security Research Team
"""

from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass
import logging

from .detector import (
    TargetContext, BackendLanguage, DatabaseType, 
    Framework, WAFType, ServerType
)

logger = logging.getLogger(__name__)


@dataclass
class PayloadScore:
    """Payload with relevance score."""
    payload: str
    score: float  # 0.0 - 1.0
    category: str
    reason: str


class ContextAwareSelector:
    """
    Enterprise-grade payload selection engine.
    
    Features:
    - Context-aware payload prioritization
    - Database-specific payload selection
    - WAF-aware bypass payload preference
    - Framework-specific vulnerability targeting
    - Smart payload ordering
    
    Example:
        selector = ContextAwareSelector()
        
        context = TargetContext(
            backend=BackendLanguage.PHP,
            database=DatabaseType.MYSQL,
            waf=WAFType.CLOUDFLARE,
        )
        
        payloads = selector.select_payloads(
            vuln_type="sqli",
            context=context,
            max_count=100
        )
    """
    
    # Priority multipliers based on context match
    CONTEXT_MULTIPLIERS = {
        "exact_match": 2.0,      # Payload specifically for detected context
        "partial_match": 1.5,   # Partially relevant
        "waf_bypass": 1.8,      # WAF bypass when WAF detected
        "generic": 1.0,         # Standard payloads
        "low_relevance": 0.5,   # Less relevant for context
    }
    
    # Database-specific payload categories
    DB_PAYLOAD_MAP = {
        DatabaseType.MYSQL: ["mysql", "union_based", "error_based", "time_based"],
        DatabaseType.POSTGRESQL: ["postgresql", "postgres"],
        DatabaseType.MSSQL: ["mssql", "sqlserver"],
        DatabaseType.ORACLE: ["oracle"],
        DatabaseType.SQLITE: ["sqlite"],
        DatabaseType.MONGODB: ["nosql", "mongodb"],
    }
    
    # Backend-specific payload preferences
    BACKEND_VULN_MAP = {
        BackendLanguage.PHP: {
            "lfi": ["php_wrappers", "log_poisoning"],
            "rce": ["linux", "obfuscated"],
            "xss": ["reflected", "dom_based"],
        },
        BackendLanguage.PYTHON: {
            "rce": ["linux", "ssti"],
            "xss": ["template_literals"],
        },
        BackendLanguage.JAVA: {
            "rce": ["ssti", "linux"],
            "sqli": ["error_based", "union_based"],
        },
        BackendLanguage.NODEJS: {
            "xss": ["dom_based", "template_literals"],
            "rce": ["linux"],
            "sqli": ["nosql"],
        },
        BackendLanguage.ASPNET: {
            "sqli": ["mssql", "error_based"],
            "rce": ["windows"],
            "lfi": ["windows"],
        },
    }
    
    # WAF-specific bypass preferences
    WAF_BYPASS_MAP = {
        WAFType.CLOUDFLARE: ["unicode_escape", "double_encode", "case_swap"],
        WAFType.AKAMAI: ["triple_encode", "null_byte"],
        WAFType.IMPERVA: ["comment_inject", "double_encode"],
        WAFType.AWS_WAF: ["case_swap", "whitespace_vary"],
        WAFType.MODSECURITY: ["unicode_escape", "comment_inject"],
    }
    
    def __init__(self):
        self._payload_cache: Dict[str, List[str]] = {}
    
    def select_payloads(
        self,
        vuln_type: str,
        context: TargetContext,
        max_count: int = 100,
        include_generic: bool = True,
    ) -> List[PayloadScore]:
        """
        Select and prioritize payloads based on context.
        
        Args:
            vuln_type: Vulnerability type (sqli, xss, rce, etc.)
            context: Detected target context
            max_count: Maximum payloads to return
            include_generic: Include generic payloads
            
        Returns:
            List of PayloadScore sorted by relevance
        """
        scored_payloads: List[PayloadScore] = []
        
        # Import payload modules dynamically
        payloads_with_categories = self._get_payloads_by_vuln(vuln_type)
        
        for payload, category in payloads_with_categories:
            score = self._calculate_score(payload, category, vuln_type, context)
            reason = self._get_score_reason(category, vuln_type, context)
            
            scored_payloads.append(PayloadScore(
                payload=payload,
                score=score,
                category=category,
                reason=reason,
            ))
        
        # Sort by score (highest first)
        scored_payloads.sort(key=lambda x: x.score, reverse=True)
        
        # Apply WAF bypass mutations to top payloads if WAF detected
        if context.waf not in (WAFType.NONE, WAFType.UNKNOWN):
            scored_payloads = self._apply_waf_mutations(
                scored_payloads[:max_count], 
                context.waf
            )
        
        logger.debug(
            f"[Selector] Selected {len(scored_payloads[:max_count])} payloads "
            f"for {vuln_type} with context {context.backend.value}/{context.database.value}"
        )
        
        return scored_payloads[:max_count]
    
    def _get_payloads_by_vuln(self, vuln_type: str) -> List[Tuple[str, str]]:
        """Get payloads with their categories."""
        payloads_with_categories = []
        
        vuln_type = vuln_type.lower()
        
        try:
            if vuln_type == "sqli":
                from ..sqli import get_all_payloads
                from ..sqli.advanced import (
                    MYSQL_PAYLOADS, MSSQL_PAYLOADS, POSTGRESQL_PAYLOADS,
                    ORACLE_PAYLOADS, SQLITE_PAYLOADS, NOSQL_PAYLOADS,
                    WAF_BYPASS_PAYLOADS, OBFUSCATED_PAYLOADS
                )
                for p in MYSQL_PAYLOADS: payloads_with_categories.append((p, "mysql"))
                for p in MSSQL_PAYLOADS: payloads_with_categories.append((p, "mssql"))
                for p in POSTGRESQL_PAYLOADS: payloads_with_categories.append((p, "postgresql"))
                for p in ORACLE_PAYLOADS: payloads_with_categories.append((p, "oracle"))
                for p in SQLITE_PAYLOADS: payloads_with_categories.append((p, "sqlite"))
                for p in NOSQL_PAYLOADS: payloads_with_categories.append((p, "nosql"))
                for p in WAF_BYPASS_PAYLOADS: payloads_with_categories.append((p, "waf_bypass"))
                for p in OBFUSCATED_PAYLOADS: payloads_with_categories.append((p, "obfuscated"))
                
            elif vuln_type == "xss":
                from ..xss import get_all_payloads
                from ..xss.advanced import (
                    REFLECTED_PAYLOADS, DOM_PAYLOADS, JAVASCRIPT_URI_PAYLOADS,
                    WAF_BYPASS_PAYLOADS, POLYGLOT_PAYLOADS, STORED_PAYLOADS
                )
                for p in REFLECTED_PAYLOADS: payloads_with_categories.append((p, "reflected"))
                for p in DOM_PAYLOADS: payloads_with_categories.append((p, "dom"))
                for p in JAVASCRIPT_URI_PAYLOADS: payloads_with_categories.append((p, "javascript"))
                for p in WAF_BYPASS_PAYLOADS: payloads_with_categories.append((p, "waf_bypass"))
                for p in POLYGLOT_PAYLOADS: payloads_with_categories.append((p, "polyglot"))
                for p in STORED_PAYLOADS: payloads_with_categories.append((p, "stored"))
                
            elif vuln_type == "rce":
                from ..rce import get_all_payloads
                from ..rce.advanced import (
                    LINUX_BASIC, LINUX_ADVANCED, LINUX_OBFUSCATED,
                    WINDOWS_BASIC, WINDOWS_ADVANCED, SSTI_PAYLOADS
                )
                for p in LINUX_BASIC + LINUX_ADVANCED: payloads_with_categories.append((p, "linux"))
                for p in LINUX_OBFUSCATED: payloads_with_categories.append((p, "obfuscated"))
                for p in WINDOWS_BASIC + WINDOWS_ADVANCED: payloads_with_categories.append((p, "windows"))
                for p in SSTI_PAYLOADS: payloads_with_categories.append((p, "ssti"))
                
            elif vuln_type == "lfi":
                from ..lfi import get_all_payloads
                from ..lfi.advanced import (
                    LINUX_FILES, WINDOWS_FILES, PHP_WRAPPERS, LOG_POISONING
                )
                for p in LINUX_FILES: payloads_with_categories.append((p, "linux"))
                for p in WINDOWS_FILES: payloads_with_categories.append((p, "windows"))
                for p in PHP_WRAPPERS: payloads_with_categories.append((p, "php_wrappers"))
                for p in LOG_POISONING: payloads_with_categories.append((p, "log_poisoning"))
                
            elif vuln_type == "ssrf":
                from ..ssrf import get_all_payloads
                from ..ssrf.advanced import (
                    LOCALHOST_BYPASS, CLOUD_METADATA, DNS_REBINDING, PROTOCOL_SMUGGLING
                )
                for p in LOCALHOST_BYPASS: payloads_with_categories.append((p, "localhost"))
                for p in CLOUD_METADATA: payloads_with_categories.append((p, "cloud"))
                for p in DNS_REBINDING: payloads_with_categories.append((p, "dns"))
                for p in PROTOCOL_SMUGGLING: payloads_with_categories.append((p, "protocol"))
                
            else:
                # Generic fallback
                from ..payloads import get_payloads_for_type
                for p in get_payloads_for_type(vuln_type):
                    payloads_with_categories.append((p, "generic"))
                    
        except ImportError as e:
            logger.warning(f"[Selector] Import error for {vuln_type}: {e}")
        
        return payloads_with_categories
    
    def _calculate_score(
        self, 
        payload: str, 
        category: str, 
        vuln_type: str,
        context: TargetContext
    ) -> float:
        """Calculate relevance score for a payload."""
        base_score = 1.0
        
        # Database match for SQLi
        if vuln_type == "sqli":
            db_categories = self.DB_PAYLOAD_MAP.get(context.database, [])
            if category in db_categories:
                base_score *= self.CONTEXT_MULTIPLIERS["exact_match"]
            elif category in ["waf_bypass", "obfuscated"]:
                base_score *= self.CONTEXT_MULTIPLIERS["waf_bypass"]
            elif context.database != DatabaseType.UNKNOWN:
                # Lower score for wrong database
                base_score *= self.CONTEXT_MULTIPLIERS["low_relevance"]
        
        # OS match for RCE/LFI
        if vuln_type in ("rce", "lfi"):
            if context.os == "windows" and category == "windows":
                base_score *= self.CONTEXT_MULTIPLIERS["exact_match"]
            elif context.os == "linux" and category == "linux":
                base_score *= self.CONTEXT_MULTIPLIERS["exact_match"]
            elif context.os == "windows" and category == "linux":
                base_score *= self.CONTEXT_MULTIPLIERS["low_relevance"]
            elif context.os == "linux" and category == "windows":
                base_score *= self.CONTEXT_MULTIPLIERS["low_relevance"]
        
        # Backend match for LFI
        if vuln_type == "lfi":
            if context.backend == BackendLanguage.PHP and category == "php_wrappers":
                base_score *= self.CONTEXT_MULTIPLIERS["exact_match"]
        
        # WAF bypass boost
        if category == "waf_bypass" and context.waf not in (WAFType.NONE, WAFType.UNKNOWN):
            base_score *= self.CONTEXT_MULTIPLIERS["waf_bypass"]
        
        # Polyglot payloads get bonus (work in multiple contexts)
        if category == "polyglot":
            base_score *= 1.3
        
        # SSTI for Python/Java
        if category == "ssti":
            if context.backend in (BackendLanguage.PYTHON, BackendLanguage.JAVA):
                base_score *= self.CONTEXT_MULTIPLIERS["exact_match"]
        
        # NoSQL for Node.js
        if category == "nosql" and context.backend == BackendLanguage.NODEJS:
            base_score *= self.CONTEXT_MULTIPLIERS["exact_match"]
        
        return min(base_score, 5.0)  # Cap at 5.0
    
    def _get_score_reason(
        self, 
        category: str, 
        vuln_type: str, 
        context: TargetContext
    ) -> str:
        """Get human-readable reason for score."""
        reasons = []
        
        if vuln_type == "sqli" and category in self.DB_PAYLOAD_MAP.get(context.database, []):
            reasons.append(f"Matches detected DB: {context.database.value}")
        
        if context.waf not in (WAFType.NONE, WAFType.UNKNOWN) and category == "waf_bypass":
            reasons.append(f"WAF bypass for: {context.waf.value}")
        
        if context.os in ("linux", "windows") and category == context.os:
            reasons.append(f"Matches OS: {context.os}")
        
        if not reasons:
            reasons.append("Generic payload")
        
        return "; ".join(reasons)
    
    def _apply_waf_mutations(
        self, 
        payloads: List[PayloadScore], 
        waf: WAFType
    ) -> List[PayloadScore]:
        """Apply WAF-specific mutations to payloads."""
        # Get preferred techniques for this WAF
        techniques = self.WAF_BYPASS_MAP.get(waf, [])
        
        # For now, just boost WAF bypass payloads
        # Full mutation will be in Phase 3
        for ps in payloads:
            if ps.category == "waf_bypass":
                ps.score *= 1.2
                ps.reason += f"; Boosted for {waf.value}"
        
        return payloads
    
    def get_optimized_payloads(
        self, 
        vuln_type: str, 
        context: TargetContext,
        max_count: int = 50
    ) -> List[str]:
        """
        Get plain list of optimized payloads (simple API).
        
        This is the main entry point for most use cases.
        """
        scored = self.select_payloads(vuln_type, context, max_count)
        return [ps.payload for ps in scored]


# Singleton
_selector: Optional[ContextAwareSelector] = None


def get_context_selector() -> ContextAwareSelector:
    """Get or create selector singleton."""
    global _selector
    if _selector is None:
        _selector = ContextAwareSelector()
    return _selector


__all__ = [
    'PayloadScore', 'ContextAwareSelector', 'get_context_selector',
]
