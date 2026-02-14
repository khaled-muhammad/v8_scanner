import asyncio
import json
import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import unquote, urljoin, urlparse

import httpx

from src.core.scanner_base import BaseScanner
from src.services.dynamic_crawler import DynamicCrawler
from src.services.session_manager import SessionManager
from src.utils.finding_utils import record_finding
from src.utils.url_utils import ensure_url_protocol

logger = logging.getLogger(__name__)


class BACScanner(BaseScanner):
    """
    ماسح التحكم في الوصول (BAC):
    - مرحلة الاكتشاف: تسجيل دخول كـ دور عالي الصلاحية ثم الزحف لاكتشاف الروابط/النهايات.
    - مرحلة الاختبار: تسجيل الدخول بأدوار منخفضة الصلاحية وتجربة الوصول لكل نهاية مكتشفة.
    - مرحلة التحليل: تسجيل الثغرات إذا أمكن الوصول لنهايات "مخصصة للإداري" من أدوار منخفضة.
    """

    def __init__(
        self,
        config: Any = None,
        client: httpx.AsyncClient = None,
    ):
        super().__init__(config=config, client=client)
        self.target = getattr(self.config, 'target_url', '') if self.config else ""
        self.login_info = getattr(self.config, 'login_data', {}) if self.config else {}
        # Use provided client or allow session manager to create one
        self.slack_webhook = None # TODO: Add to config if needed
        
        # Initialize SessionManager with target from config
        self.session_manager = SessionManager(base_url=ensure_url_protocol(self.target))
        
        # مسار ملف تعريف الأدوار
        self.roles_profile_path = (
            Path(__file__).resolve().parents[1] / "profiles" / "roles_profile.json"
        )
        # مؤشرات نصية شائعة لرفض الوصول في المحتوى
        self.deny_markers: List[str] = [
            "access denied",
            "unauthorized",
            "forbidden",
            "permission denied",
            "not allowed",
        ]

    def _load_roles_profile(self) -> Dict:
        """تحميل ملف تعريف الأدوار JSON أو توفير إعداد افتراضي."""
        try:
            with open(self.roles_profile_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                # تحقق أولي من البنية
                if not isinstance(data, dict) or "roles" not in data:
                    raise ValueError("Invalid roles_profile.json structure")
                # تمرير allowed_auth_domains إلى SessionManager إن وجدت
                try:
                    allowed = data.get("allowed_auth_domains", [])
                    if allowed:
                        self.session_manager.set_allowed_auth_domains(allowed)
                except Exception:
                    pass  # Logged above or intentional skip
                # تحميل مؤشرات الرفض النصية إن وجدت في الملف
                try:
                    markers = data.get("deny_markers")
                    if isinstance(markers, list) and markers:
                        self.deny_markers = [str(m).lower() for m in markers]
                except Exception:
                    pass  # Logged above or intentional skip
                return data
        except Exception as e:
            logger.warning(
                f"[BAC] Failed to load roles_profile.json: {e}. Using fallback profile."
            )
            # ملف افتراضي يعتمد على login_info الممرر من الإعدادات
            return {
                "high_privilege_role": "admin",
                "roles": [
                    {
                        "role": "admin",
                        "description": "Fallback admin role",
                        "login": self.login_info,
                        "default_headers": {"X-Priv-Level": "admin"},
                        "allow_patterns": ["/admin", "/manage", "/config"],
                        "deny_patterns": [],
                    },
                    {
                        "role": "authenticated",
                        "description": "Fallback authenticated role",
                        "login": None,
                        "default_headers": {"X-Priv-Level": "user"},
                        "allow_patterns": ["/", "/api"],
                        "deny_patterns": ["/admin", "/internal"],
                    },
                    {
                        "role": "guest",
                        "description": "Fallback guest role",
                        "login": None,
                        "default_headers": {"X-Priv-Level": "guest"},
                        "allow_patterns": ["/"],
                        "deny_patterns": ["/admin", "/internal", "/manage", "/config"],
                    },
                ],
            }

    def _normalize_login(
        self, login: Optional[Dict], role: str, default_headers: Optional[Dict]
    ) -> Optional[Dict]:
        """تطبيع معلومات تسجيل الدخول لتتوافق مع الهدف الحالي وإضافة رؤوس الدور."""
        if not login:
            return None
        login_info = dict(login)
        login_info["role"] = role
        # دمج الرؤوس الافتراضية للدور
        headers = dict(login_info.get("headers", {}))
        if default_headers:
            headers.update(default_headers)
        login_info["headers"] = headers
        # ضبط عنوان تسجيل الدخول: احترم العنوان المطلق ولا تعيد كتابة المضيف
        url = login_info.get("url")
        target_base = ensure_url_protocol(self.target)
        if url:
            if not str(url).startswith("http"):
                url = urljoin(target_base, url)
            else:
                # URL مطلق: لا تُعدّل scheme/netloc لدعم SSO والنطاقات الفرعية المختلفة
                url = str(url)
            login_info["url"] = url
        return login_info

    def _same_host(self, url: str) -> bool:
        try:
            target_host = urlparse(ensure_url_protocol(self.target)).hostname or ""
            host = urlparse(url).hostname or ""
            if not target_host or not host:
                return False
            # تضمين نفس المضيف أو النطاقات الفرعية، وتجاهل اختلاف المنافذ
            return (
                host == target_host
                or host.endswith("." + target_host)
                or target_host.endswith("." + host)
            )
        except Exception:
            return False

    def _endpoint_path(self, url: str) -> str:
        try:
            path = urlparse(url).path or "/"
            path = unquote(path)
            if path != "/" and path.endswith("/"):
                path = path[:-1]
            while "//" in path:
                path = path.replace("//", "/")
            return path if path.startswith("/") else "/" + path
        except Exception:
            return "/"

    def _matches_any_regex(self, path: str, patterns: Optional[List[str]]) -> bool:
        patterns = patterns or []
        if not patterns:
            return False
        for pat in patterns:
            try:
                anchored = pat if pat.startswith("^") else "^" + pat
                if re.match(anchored, path):
                    return True
            except re.error:
                # في حال وجود نمط غير صالح، نرجع لمطابقة البادئة البسيطة
                if path.startswith(pat):
                    return True
        return False

    def _is_restricted_for_role(self, path: str, high_def: Dict, low_def: Dict) -> bool:
        """تحديد إن كانت النهاية تُعتبر "إدارية" بالنسبة لدور منخفض الصلاحيات."""
        high_allow = high_def.get("allow_patterns", [])
        low_allow = low_def.get("allow_patterns", [])
        low_deny = low_def.get("deny_patterns", [])
        # النهاية إدارية إذا كانت ضمن المسموح للمدير، ومرفوضة أو غير مُعلنة للدور المنخفض
        return self._matches_any_regex(path, high_allow) and (
            self._matches_any_regex(path, low_deny)
            or not self._matches_any_regex(path, low_allow)
        )

    async def _discover_endpoints(self, high_def: Dict) -> List[str]:
        """تسجيل الدخول كـ دور عالي الصلاحية ثم الزحف لاكتشاف الروابط داخل نفس المضيف."""
        await self.session_manager.logout_httpx()
        login_info = self._normalize_login(
            high_def.get("login"), high_def.get("role"), high_def.get("default_headers")
        )
        ok = await self.session_manager.login_httpx(login_info) if login_info else True
        if not ok:
            logger.warning(
                "[BAC] High-privilege login failed; discovery may be incomplete."
            )
        try:
            cookies = self.session_manager.cookies
            # Pass an HTTP client (from session manager) and config to DynamicCrawler
            client = await self.session_manager.ensure_async_client()
            crawler = DynamicCrawler(client, self.config)
            target_url = ensure_url_protocol(self.target)
            discovered = await crawler.crawl(target_url, depth=3)
            # crawl() returns a Set[str] of URLs
            links = [link for link in discovered if self._same_host(link)]
            logger.info(f"[BAC] Discovery collected {len(links)} endpoints")
            return links
        except Exception as e:
            logger.error(f"[BAC] Discovery error: {e}")
            return []

    async def _test_role_access(
        self, role_def: Dict, endpoints: List[str]
    ) -> Dict[str, Dict]:
        """تسجيل الدخول بالدور المحدد وتجربة الوصول للنهايات وإرجاع الحالات."""
        await self.session_manager.logout_httpx()
        login_info = self._normalize_login(
            role_def.get("login"), role_def.get("role"), role_def.get("default_headers")
        )
        if login_info:
            await self.session_manager.login_httpx(login_info)
        client = await self.session_manager.ensure_async_client()
        results: Dict[str, Dict] = {}
        for url in endpoints:
            try:
                resp = await client.get(url, headers=self.session_manager.headers)
                history = getattr(resp, "history", [])
                # تحليل المحتوى لاكتشاف دلالات الرفض
                body_lower = ""
                matched_markers: List[str] = []
                try:
                    body_lower = resp.text.lower()
                    matched_markers = [m for m in self.deny_markers if m in body_lower]
                except Exception:
                    pass  # Logged above or intentional skip
                results[url] = {
                    "status": resp.status_code,
                    "redirected": bool(history),
                    "content_denied": bool(matched_markers),
                    "matched_deny_markers": matched_markers,
                }
            except Exception as e:
                results[url] = {
                    "status": 0,
                    "error": str(e),
                    "redirected": False,
                    "content_denied": False,
                    "matched_deny_markers": [],
                }
        return results

    async def scan(self, target: str = "", **kwargs) -> list:
        if target:
            self.target = target
        logger.info(f"Starting Broken Access Control scan on {self.target}")
        roles_profile = self._load_roles_profile()
        high_role_key = roles_profile.get("high_privilege_role", "admin")
        role_defs = roles_profile.get("roles", [])
        high_def = next((r for r in role_defs if r.get("role") == high_role_key), None)
        if not high_def:
            logger.warning(
                "[BAC] No high_privilege_role found; using fallback admin role"
            )
            high_def = {
                "role": "admin",
                "login": self.login_info,
                "default_headers": {"X-Priv-Level": "admin"},
                "allow_patterns": ["/admin"],
                "deny_patterns": [],
            }
        # مرحلة الاكتشاف
        endpoints = await self._discover_endpoints(high_def)
        if not endpoints:
            logger.info("[BAC] No endpoints discovered; skipping BAC tests")
            return self.findings
        # مرحلة الاختبار والتحليل للأدوار المنخفضة
        lower_defs = [r for r in role_defs if r.get("role") != high_def.get("role")]
        for low_def in lower_defs:
            role_name = low_def.get("role", "unknown")
            logger.info(f"[BAC] Testing access as role: {role_name}")
            access_map = await self._test_role_access(low_def, endpoints)
            for url, info in access_map.items():
                path = self._endpoint_path(url)
                status = info.get("status", 0)
                # يعتبر الوصول ثغرة إذا كانت النهاية إدارية بالنسبة للدور المنخفض، ولم تُرجع 401/403 أو لم تكن إعادة توجيه واضحة
                if self._is_restricted_for_role(path, high_def, low_def):
                    blocked = status in (401, 403)
                    redirected = info.get("redirected", False)
                    if (
                        not blocked
                        and not redirected
                        and status >= 200
                        and status < 400
                    ):
                        ha = self._matches_any_regex(
                            path, high_def.get("allow_patterns", [])
                        )
                        ld = self._matches_any_regex(
                            path, low_def.get("deny_patterns", [])
                        )
                        la = self._matches_any_regex(
                            path, low_def.get("allow_patterns", [])
                        )
                        content_denied = info.get("content_denied", False)
                        markers = info.get("matched_deny_markers", [])
                        reason = (
                            f"ha={ha} ld={ld} la={la} blocked={blocked} redirected={redirected} "
                            f"content_denied={content_denied} status={status}"
                        )
                        evidence = (
                            f"Endpoint accessible by role '{role_name}' despite restrictions | "
                            f"Status={status} | Reason: {reason}"
                        )
                        record_finding(
                            self.findings,
                            getattr(self, "db", None),
                            section="bac",
                            url=url,
                            param=None,
                            payload=None,
                            method="GET",
                            evidence=evidence,
                            severity="High",
                            extra={
                                "role": role_name,
                                "status": status,
                                "reason": reason,
                                "matched_deny_markers": markers,
                                "endpoint_path": path,
                            },
                        )
                        logger.warning(
                            f"[BAC] Potential BAC: {url} accessible by '{role_name}' (status={status}) reason={reason}"
                        )
        logger.info(
            f"Finished Broken Access Control scan on {self.target}. Found {len(self.findings)} findings."
        )
        return self.findings

    def _normalize_login_duplicate(self, login_info: Dict[str, Any]) -> Dict[str, Any]:
        normalized = dict(
            self._normalize_login(
                login_info,
                role=self.login_info.get("role", "unknown"),
                default_headers=None,
            )
            or {}
        )
        url = str(normalized.get("url", ""))
        method = str(normalized.get("method", "POST")).upper()
        normalized["method"] = method
        hdrs = dict(normalized.get("headers") or {})
        base_headers = self.session_manager.headers if self.session_manager else {}
        merged_headers = {**base_headers, **hdrs}
        normalized["headers"] = merged_headers
        try:
            if url.startswith("http://") or url.startswith("https://"):
                normalized["url"] = url
            else:
                base = ensure_url_protocol(self.target)
                normalized["url"] = urljoin(base, url)
        except Exception:
            normalized["url"] = url
        return normalized
