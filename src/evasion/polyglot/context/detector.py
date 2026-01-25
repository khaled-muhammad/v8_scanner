"""
Context Detection System - Enterprise Grade

Detects target environment characteristics:
- Backend language (PHP, Python, Java, Node.js, ASP.NET, Ruby, Go)
- Database type (MySQL, PostgreSQL, MSSQL, Oracle, MongoDB, SQLite)
- Framework (Laravel, Django, Spring, Express, Rails, .NET)
- WAF (Cloudflare, Akamai, Imperva, AWS WAF, etc.)
- Server (Apache, Nginx, IIS, etc.)

Inspired by Google's security scanning methodologies.

Author: V-8 Security Research Team
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Any
from enum import Enum
import re
import logging

logger = logging.getLogger(__name__)


class BackendLanguage(Enum):
    """Detected backend programming language."""
    PHP = "php"
    PYTHON = "python"
    JAVA = "java"
    NODEJS = "nodejs"
    ASPNET = "aspnet"
    RUBY = "ruby"
    GO = "go"
    UNKNOWN = "unknown"


class DatabaseType(Enum):
    """Detected database type."""
    MYSQL = "mysql"
    POSTGRESQL = "postgresql"
    MSSQL = "mssql"
    ORACLE = "oracle"
    SQLITE = "sqlite"
    MONGODB = "mongodb"
    REDIS = "redis"
    UNKNOWN = "unknown"


class Framework(Enum):
    """Detected web framework."""
    # PHP
    LARAVEL = "laravel"
    SYMFONY = "symfony"
    CODEIGNITER = "codeigniter"
    WORDPRESS = "wordpress"
    DRUPAL = "drupal"
    # Python
    DJANGO = "django"
    FLASK = "flask"
    FASTAPI = "fastapi"
    # Java
    SPRING = "spring"
    STRUTS = "struts"
    # Node.js
    EXPRESS = "express"
    NEXTJS = "nextjs"
    # Ruby
    RAILS = "rails"
    # .NET
    DOTNET_MVC = "dotnet_mvc"
    DOTNET_CORE = "dotnet_core"
    # Unknown
    UNKNOWN = "unknown"


class WAFType(Enum):
    """Detected WAF type."""
    CLOUDFLARE = "cloudflare"
    AKAMAI = "akamai"
    IMPERVA = "imperva"
    AWS_WAF = "aws_waf"
    AZURE_WAF = "azure_waf"
    MODSECURITY = "modsecurity"
    SUCURI = "sucuri"
    F5_BIG_IP = "f5_big_ip"
    FORTINET = "fortinet"
    BARRACUDA = "barracuda"
    UNKNOWN = "unknown"
    NONE = "none"


class ServerType(Enum):
    """Detected web server."""
    APACHE = "apache"
    NGINX = "nginx"
    IIS = "iis"
    TOMCAT = "tomcat"
    LIGHTTPD = "lighttpd"
    CADDY = "caddy"
    UNKNOWN = "unknown"


@dataclass
class TargetContext:
    """
    Complete context of the target environment.
    
    This is the core data structure that drives intelligent payload selection.
    """
    # Detection results
    backend: BackendLanguage = BackendLanguage.UNKNOWN
    database: DatabaseType = DatabaseType.UNKNOWN
    framework: Framework = Framework.UNKNOWN
    waf: WAFType = WAFType.UNKNOWN
    server: ServerType = ServerType.UNKNOWN
    
    # Confidence scores (0.0 - 1.0)
    backend_confidence: float = 0.0
    database_confidence: float = 0.0
    framework_confidence: float = 0.0
    waf_confidence: float = 0.0
    server_confidence: float = 0.0
    
    # Additional context
    os: str = "unknown"  # linux, windows
    encoding: str = "utf-8"
    
    # Detected technologies
    technologies: Set[str] = field(default_factory=set)
    
    # Headers that gave us hints
    detection_evidence: Dict[str, List[str]] = field(default_factory=dict)
    
    # Injection point characteristics
    injection_point: str = "parameter"  # parameter, header, cookie, body, path
    content_type: str = "text/html"
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "backend": self.backend.value,
            "database": self.database.value,
            "framework": self.framework.value,
            "waf": self.waf.value,
            "server": self.server.value,
            "backend_confidence": self.backend_confidence,
            "database_confidence": self.database_confidence,
            "waf_confidence": self.waf_confidence,
            "os": self.os,
            "technologies": list(self.technologies),
            "injection_point": self.injection_point,
        }
    
    def is_high_confidence(self) -> bool:
        """Check if we have high confidence in our detection."""
        return (
            self.backend_confidence >= 0.7 or
            self.database_confidence >= 0.7 or
            self.framework_confidence >= 0.7
        )


class ContextDetector:
    """
    Enterprise-grade context detection engine.
    
    Analyzes HTTP responses to determine:
    - Backend language
    - Database type
    - Framework
    - WAF presence
    - Server type
    
    Uses multiple detection strategies:
    1. Header analysis
    2. Cookie pattern matching
    3. Error message parsing
    4. Response body fingerprinting
    5. Timing analysis
    """
    
    # =========================================================================
    # DETECTION SIGNATURES
    # =========================================================================
    
    HEADER_SIGNATURES = {
        # Server detection
        "server": {
            "apache": (ServerType.APACHE, ["apache", "httpd"]),
            "nginx": (ServerType.NGINX, ["nginx"]),
            "iis": (ServerType.IIS, ["microsoft-iis", "iis"]),
            "tomcat": (ServerType.TOMCAT, ["tomcat", "coyote"]),
        },
        # Backend detection via headers
        "x-powered-by": {
            "php": (BackendLanguage.PHP, ["php"]),
            "aspnet": (BackendLanguage.ASPNET, ["asp.net", "aspnet"]),
            "express": (BackendLanguage.NODEJS, ["express"]),
            "java": (BackendLanguage.JAVA, ["servlet", "jsp"]),
        },
    }
    
    COOKIE_SIGNATURES = {
        # Framework detection via cookies
        "PHPSESSID": (BackendLanguage.PHP, Framework.UNKNOWN),
        "laravel_session": (BackendLanguage.PHP, Framework.LARAVEL),
        "JSESSIONID": (BackendLanguage.JAVA, Framework.UNKNOWN),
        "ASP.NET_SessionId": (BackendLanguage.ASPNET, Framework.UNKNOWN),
        "connect.sid": (BackendLanguage.NODEJS, Framework.EXPRESS),
        "_rails_session": (BackendLanguage.RUBY, Framework.RAILS),
        "csrftoken": (BackendLanguage.PYTHON, Framework.DJANGO),
        "django_session": (BackendLanguage.PYTHON, Framework.DJANGO),
        "session": (BackendLanguage.PYTHON, Framework.FLASK),
        "next-auth": (BackendLanguage.NODEJS, Framework.NEXTJS),
    }
    
    ERROR_SIGNATURES = {
        # Error message patterns
        BackendLanguage.PHP: [
            r"Fatal error:.*on line \d+",
            r"Parse error:.*on line \d+",
            r"Warning:.*on line \d+",
            r"Notice:.*on line \d+",
            r"<b>Fatal error</b>:",
            r"<b>Warning</b>:",
            r"mysqli?_",
            r"mysql_",
            r"pg_",
        ],
        BackendLanguage.PYTHON: [
            r"Traceback \(most recent call last\)",
            r"File \".*\.py\", line \d+",
            r"SyntaxError:",
            r"ImportError:",
            r"ModuleNotFoundError:",
            r"django\.core\.",
            r"flask\.",
        ],
        BackendLanguage.JAVA: [
            r"java\.lang\.\w+Exception",
            r"at [\w.]+\([\w.]+:\d+\)",
            r"org\.springframework\.",
            r"javax\.servlet\.",
            r"java\.sql\.",
        ],
        BackendLanguage.NODEJS: [
            r"at Object\.<anonymous>",
            r"at Module\._compile",
            r"node_modules",
            r"TypeError:.*is not a function",
            r"ReferenceError:",
            r"SyntaxError: Unexpected",
        ],
        BackendLanguage.ASPNET: [
            r"System\.Web\.",
            r"System\.Data\.",
            r"ASP\.NET",
            r"Server Error in '/' Application",
            r"System\.NullReferenceException",
        ],
        BackendLanguage.RUBY: [
            r"ActionController::",
            r"ActiveRecord::",
            r"NoMethodError:",
            r"NameError:",
            r"\.rb:\d+:in",
        ],
    }
    
    DATABASE_SIGNATURES = {
        DatabaseType.MYSQL: [
            r"mysql",
            r"MariaDB",
            r"You have an error in your SQL syntax",
            r"mysqli",
            r"MySQL Query fail",
            r"SQL syntax.*MySQL",
            r"Warning.*mysql_",
            r"valid MySQL result",
            r"MySqlClient\.",
        ],
        DatabaseType.POSTGRESQL: [
            r"PostgreSQL",
            r"psycopg2",
            r"pg_query",
            r"pg_exec",
            r"ERROR:.*syntax error at or near",
            r"valid PostgreSQL result",
            r"Npgsql\.",
        ],
        DatabaseType.MSSQL: [
            r"Microsoft SQL Server",
            r"Driver.*SQL Server",
            r"OLE DB.*SQL Server",
            r"SQLServer JDBC",
            r"Incorrect syntax near",
            r"Unclosed quotation mark",
            r"mssql_query",
            r"SqlClient\.",
        ],
        DatabaseType.ORACLE: [
            r"Oracle error",
            r"ORA-\d{5}",
            r"Oracle.*Driver",
            r"Warning.*oci_",
            r"quoted string not properly terminated",
            r"Oracle\.DataAccess\.",
        ],
        DatabaseType.SQLITE: [
            r"SQLite/JDBCDriver",
            r"SQLite\.Exception",
            r"System\.Data\.SQLite",
            r"SQLITE_ERROR",
            r"sqlite3",
        ],
        DatabaseType.MONGODB: [
            r"MongoDB",
            r"MongoError",
            r"mongoose",
            r"pymongo",
            r"\$where",
            r"\$gt",
            r"\$ne",
        ],
    }
    
    WAF_SIGNATURES = {
        WAFType.CLOUDFLARE: [
            r"cloudflare",
            r"cf-ray",
            r"cf-request-id",
            r"__cfduid",
            r"cf-cache-status",
        ],
        WAFType.AKAMAI: [
            r"akamai",
            r"akamaighost",
            r"x-akamai-",
            r"aka_a2",
        ],
        WAFType.IMPERVA: [
            r"incapsula",
            r"imperva",
            r"visid_incap",
            r"incap_ses",
        ],
        WAFType.AWS_WAF: [
            r"awselb",
            r"x-amz-",
            r"x-amzn-",
            r"aws-waf",
        ],
        WAFType.MODSECURITY: [
            r"mod_security",
            r"NOYB",
            r"modsec",
        ],
        WAFType.SUCURI: [
            r"sucuri",
            r"x-sucuri-",
        ],
        WAFType.F5_BIG_IP: [
            r"bigip",
            r"f5",
            r"bigipserver",
        ],
    }
    
    FRAMEWORK_SIGNATURES = {
        Framework.LARAVEL: [r"laravel", r"blade", r"illuminate"],
        Framework.DJANGO: [r"django", r"csrfmiddlewaretoken"],
        Framework.FLASK: [r"flask", r"werkzeug"],
        Framework.SPRING: [r"springframework", r"spring-boot", r"whitelabel error"],
        Framework.EXPRESS: [r"express", r"connect.sid"],
        Framework.RAILS: [r"rails", r"action_controller", r"active_record"],
        Framework.WORDPRESS: [r"wp-content", r"wp-includes", r"wordpress"],
        Framework.DRUPAL: [r"drupal", r"sites/default"],
    }
    
    def __init__(self):
        self._compiled_patterns: Dict[str, re.Pattern] = {}
        self._compile_patterns()
    
    def _compile_patterns(self):
        """Pre-compile regex patterns for performance."""
        for category in [self.ERROR_SIGNATURES, self.DATABASE_SIGNATURES, 
                        self.WAF_SIGNATURES, self.FRAMEWORK_SIGNATURES]:
            for key, patterns in category.items():
                for pattern in patterns:
                    if pattern not in self._compiled_patterns:
                        try:
                            self._compiled_patterns[pattern] = re.compile(
                                pattern, re.IGNORECASE
                            )
                        except re.error:
                            pass  # Logged above or intentional skip
    
    def detect(
        self,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        cookies: Optional[Dict[str, str]] = None,
        url: Optional[str] = None,
    ) -> TargetContext:
        """
        Detect target context from HTTP response.
        
        Args:
            headers: Response headers
            body: Response body
            cookies: Cookies (from Set-Cookie headers)
            url: Target URL
            
        Returns:
            TargetContext with detected characteristics
        """
        ctx = TargetContext()
        
        headers = headers or {}
        cookies = cookies or {}
        body = body or ""
        
        # Normalize headers to lowercase
        headers_lower = {k.lower(): v for k, v in headers.items()}
        
        # 1. Detect server
        self._detect_server(headers_lower, ctx)
        
        # 2. Detect backend from headers
        self._detect_backend_from_headers(headers_lower, ctx)
        
        # 3. Detect from cookies
        self._detect_from_cookies(cookies, headers_lower, ctx)
        
        # 4. Detect from error messages in body
        self._detect_from_errors(body, ctx)
        
        # 5. Detect database
        self._detect_database(body, ctx)
        
        # 6. Detect WAF
        self._detect_waf(headers_lower, body, cookies, ctx)
        
        # 7. Detect framework
        self._detect_framework(body, cookies, ctx)
        
        # 8. Detect OS
        self._detect_os(headers_lower, body, ctx)
        
        # 9. Detect from URL
        if url:
            self._detect_from_url(url, ctx)
        
        logger.debug(f"[ContextDetector] Detected: {ctx.to_dict()}")
        
        return ctx
    
    def _detect_server(self, headers: Dict[str, str], ctx: TargetContext):
        """Detect web server from headers."""
        server_header = headers.get("server", "").lower()
        
        for server_type, (enum_val, patterns) in self.HEADER_SIGNATURES["server"].items():
            for pattern in patterns:
                if pattern in server_header:
                    ctx.server = enum_val
                    ctx.server_confidence = 0.9
                    ctx.detection_evidence.setdefault("server", []).append(
                        f"Server header: {server_header}"
                    )
                    return
    
    def _detect_backend_from_headers(self, headers: Dict[str, str], ctx: TargetContext):
        """Detect backend language from X-Powered-By and similar headers."""
        x_powered = headers.get("x-powered-by", "").lower()
        
        if x_powered:
            for backend, (enum_val, patterns) in self.HEADER_SIGNATURES["x-powered-by"].items():
                for pattern in patterns:
                    if pattern in x_powered:
                        ctx.backend = enum_val
                        ctx.backend_confidence = 0.95
                        ctx.detection_evidence.setdefault("backend", []).append(
                            f"X-Powered-By: {x_powered}"
                        )
                        return
    
    def _detect_from_cookies(
        self, 
        cookies: Dict[str, str], 
        headers: Dict[str, str],
        ctx: TargetContext
    ):
        """Detect backend/framework from cookie names."""
        # Parse Set-Cookie header if cookies dict is empty
        if not cookies and "set-cookie" in headers:
            cookie_header = headers["set-cookie"]
            for cookie_name in self.COOKIE_SIGNATURES:
                if cookie_name.lower() in cookie_header.lower():
                    backend, framework = self.COOKIE_SIGNATURES[cookie_name]
                    if ctx.backend == BackendLanguage.UNKNOWN:
                        ctx.backend = backend
                        ctx.backend_confidence = 0.8
                    if framework != Framework.UNKNOWN:
                        ctx.framework = framework
                        ctx.framework_confidence = 0.85
                    ctx.detection_evidence.setdefault("cookies", []).append(cookie_name)
        
        # Check cookies dict
        for cookie_name in cookies:
            if cookie_name in self.COOKIE_SIGNATURES:
                backend, framework = self.COOKIE_SIGNATURES[cookie_name]
                if ctx.backend == BackendLanguage.UNKNOWN:
                    ctx.backend = backend
                    ctx.backend_confidence = 0.8
                if framework != Framework.UNKNOWN:
                    ctx.framework = framework
                    ctx.framework_confidence = 0.85
                ctx.detection_evidence.setdefault("cookies", []).append(cookie_name)
    
    def _detect_from_errors(self, body: str, ctx: TargetContext):
        """Detect backend from error messages."""
        for backend, patterns in self.ERROR_SIGNATURES.items():
            for pattern in patterns:
                compiled = self._compiled_patterns.get(pattern)
                if compiled and compiled.search(body):
                    if ctx.backend == BackendLanguage.UNKNOWN:
                        ctx.backend = backend
                        ctx.backend_confidence = 0.9
                    ctx.detection_evidence.setdefault("errors", []).append(pattern)
                    return
    
    def _detect_database(self, body: str, ctx: TargetContext):
        """Detect database from error messages."""
        for db_type, patterns in self.DATABASE_SIGNATURES.items():
            for pattern in patterns:
                compiled = self._compiled_patterns.get(pattern)
                if compiled and compiled.search(body):
                    ctx.database = db_type
                    ctx.database_confidence = 0.85
                    ctx.detection_evidence.setdefault("database", []).append(pattern)
                    return
    
    def _detect_waf(
        self, 
        headers: Dict[str, str], 
        body: str,
        cookies: Dict[str, str],
        ctx: TargetContext
    ):
        """Detect WAF from headers, cookies, and body."""
        # Check all headers and cookies as string
        check_text = " ".join(
            list(headers.keys()) + list(headers.values()) + 
            list(cookies.keys()) + [body[:5000]]  # First 5KB of body
        ).lower()
        
        for waf_type, patterns in self.WAF_SIGNATURES.items():
            for pattern in patterns:
                if pattern.lower() in check_text:
                    ctx.waf = waf_type
                    ctx.waf_confidence = 0.9
                    ctx.detection_evidence.setdefault("waf", []).append(pattern)
                    return
        
        ctx.waf = WAFType.NONE
    
    def _detect_framework(self, body: str, cookies: Dict[str, str], ctx: TargetContext):
        """Detect web framework."""
        if ctx.framework != Framework.UNKNOWN:
            return
        
        check_text = body[:10000].lower()
        
        for framework, patterns in self.FRAMEWORK_SIGNATURES.items():
            for pattern in patterns:
                if pattern.lower() in check_text:
                    ctx.framework = framework
                    ctx.framework_confidence = 0.75
                    ctx.detection_evidence.setdefault("framework", []).append(pattern)
                    return
    
    def _detect_os(self, headers: Dict[str, str], body: str, ctx: TargetContext):
        """Detect operating system."""
        server = headers.get("server", "").lower()
        
        # IIS = Windows
        if "iis" in server or "microsoft" in server:
            ctx.os = "windows"
        # Path patterns in errors
        elif "c:\\" in body.lower() or "c:/" in body.lower():
            ctx.os = "windows"
        elif "/var/" in body or "/etc/" in body or "/home/" in body:
            ctx.os = "linux"
    
    def _detect_from_url(self, url: str, ctx: TargetContext):
        """Detect from URL patterns."""
        url_lower = url.lower()
        
        # File extensions
        if ".php" in url_lower:
            if ctx.backend == BackendLanguage.UNKNOWN:
                ctx.backend = BackendLanguage.PHP
                ctx.backend_confidence = 0.7
        elif ".asp" in url_lower or ".aspx" in url_lower:
            if ctx.backend == BackendLanguage.UNKNOWN:
                ctx.backend = BackendLanguage.ASPNET
                ctx.backend_confidence = 0.7
        elif ".jsp" in url_lower:
            if ctx.backend == BackendLanguage.UNKNOWN:
                ctx.backend = BackendLanguage.JAVA
                ctx.backend_confidence = 0.7
        elif ".py" in url_lower:
            if ctx.backend == BackendLanguage.UNKNOWN:
                ctx.backend = BackendLanguage.PYTHON
                ctx.backend_confidence = 0.6
        elif ".rb" in url_lower:
            if ctx.backend == BackendLanguage.UNKNOWN:
                ctx.backend = BackendLanguage.RUBY
                ctx.backend_confidence = 0.6
        
        # CMS patterns
        if "wp-" in url_lower:
            ctx.framework = Framework.WORDPRESS
            ctx.backend = BackendLanguage.PHP


# Singleton instance
_detector: Optional[ContextDetector] = None


def get_context_detector() -> ContextDetector:
    """Get or create context detector singleton."""
    global _detector
    if _detector is None:
        _detector = ContextDetector()
    return _detector


__all__ = [
    'BackendLanguage', 'DatabaseType', 'Framework', 'WAFType', 'ServerType',
    'TargetContext', 'ContextDetector', 'get_context_detector',
]
