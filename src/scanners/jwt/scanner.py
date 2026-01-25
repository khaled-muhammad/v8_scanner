"""
JWT Vulnerability Scanner.

This module scans for common JWT security vulnerabilities including:
- None algorithm attack
- Weak signing algorithms
- Missing signature verification
- Key confusion attacks
- Expired tokens still accepted
"""

import asyncio
import base64
import json
import logging
from concurrent.futures import ProcessPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

import httpx

from src.core.scanner_base import BaseScanner
from src.services.token_analyzer import detect_token_type, get_token_claims, is_token_expired

logger = logging.getLogger(__name__)


class JWTScanner(BaseScanner):
    """Scanner for JWT-specific vulnerabilities."""

    # Class-level executor to prevent re-instantiation overhead
    _pool = None

    @classmethod
    def get_pool(cls):
        if cls._pool is None:
            cls._pool = ProcessPoolExecutor(max_workers=4)
        return cls._pool

    def __init__(self, config=None, client=None):
        """Initialize JWT scanner."""
        super().__init__(config, client)
        self.name = "JWT Security Scanner"
        
        # Fix Issue #7: Initialize rate limiter
        # Fix Issue #7: Initialize rate limiter
        from src.utils.rate_limiter import SmartRateLimiter, RateLimitConfig
        # Configure for ~2 requests per second (0.5s delay)
        config = RateLimitConfig(min_delay=0.5, max_delay=1.0, jitter=True)
        self.rate_limiter = SmartRateLimiter(config=config)

    async def test(self, url: str, params: List[str]) -> List[Dict[str, Any]]:
        """
        Test for JWT vulnerabilities.

        Args:
            url: Target URL
            params: Parameters to test

        Returns:
            List of vulnerability findings
        """
        findings = []

        # Extract JWT tokens from various sources
        tokens = await self._extract_jwt_tokens(url)

        for token in tokens:
            # Test for none algorithm
            none_vuln = await self._test_none_algorithm(url, token)
            if none_vuln:
                findings.append(none_vuln)

            # Test for algorithm confusion
            alg_vuln = await self._test_algorithm_confusion(url, token)
            if alg_vuln:
                findings.append(alg_vuln)

            # Test for expired token acceptance
            exp_vuln = await self._test_expired_token_acceptance(url, token)
            if exp_vuln:
                findings.append(exp_vuln)

            # Test for weak keys
            weak_key_vuln = await self._test_weak_keys(url, token)
            if weak_key_vuln:
                findings.append(weak_key_vuln)

        # Save findings to database
        for finding in findings:
            await self._save_finding(finding)

        return findings

    async def scan(self, url: str, param_list: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        """
        Main scanning method required by BaseScanner.

        Args:
            url: Target URL to scan
            param_list: Optional list of parameters (not used for JWT scanning)

        Returns:
            List of vulnerability findings
        """
        logger.info(f"[JWT] Starting JWT security scan on {url}")
        
        # JWT scanning doesn't require parameter list
        # Call the test method which contains the actual logic
        return await self.test(url, param_list or [])

    async def _extract_jwt_tokens(self, url: str) -> List[str]:
        """
        Extract JWT tokens from response headers and body.

        Args:
            url: Target URL

        Returns:
            List of JWT tokens found
        """
        tokens = []

        try:
            # Fix Issue #7 & #8: Make rate-limited request with redirect validation
            async with self.rate_limiter:
                resp = await self.client.get(
                    url,
                    follow_redirects=True,
                    max_redirects=3,  # Limit redirects
                )

            # Check Authorization header
            auth_header = resp.headers.get("Authorization", "")
            if "Bearer " in auth_header:
                token = auth_header.replace("Bearer ", "").strip()
                if detect_token_type(token) == "jwt":
                    tokens.append(token)

            # Check Set-Cookie headers
            set_cookie = resp.headers.get("set-cookie", "")
            if set_cookie:
                # Simple extraction (could be improved)
                parts = set_cookie.split(";")
                for part in parts:
                    if "=" in part and len(part.split("=")[1]) > 100:
                        potential_token = part.split("=")[1].strip()
                        if detect_token_type(potential_token) == "jwt":
                            tokens.append(potential_token)

            # Check response body for tokens
            try:
                body = resp.json()
                tokens.extend(self._extract_tokens_from_dict(body))
            except Exception:
                pass

        except httpx.TooManyRedirects:
            logger.warning(f"Too many redirects for {url}")
        except Exception as e:
            logger.debug(f"Failed to extract JWT tokens: {e}")

        return list(set(tokens))  # Remove duplicates

    def _extract_tokens_from_dict(self, data: Any) -> List[str]:
        """Recursively extract JWT tokens from dictionary."""
        tokens = []

        if isinstance(data, dict):
            for key, value in data.items():
                if isinstance(value, str) and len(value) > 100:
                    if detect_token_type(value) == "jwt":
                        tokens.append(value)
                else:
                    tokens.extend(self._extract_tokens_from_dict(value))
        elif isinstance(data, list):
            for item in data:
                tokens.extend(self._extract_tokens_from_dict(item))

        return tokens

    async def _test_none_algorithm(
        self, url: str, token: str
    ) -> Optional[Dict[str, Any]]:
        """
        Test for 'none' algorithm vulnerability.

        Args:
            url: Target URL
            token: Original JWT token

        Returns:
            Vulnerability finding if vulnerable, None otherwise
        """
        try:
            # Parse original token
            parts = token.split(".")
            if len(parts) != 3:
                return None

            # Decode header and payload
            header = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
            payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))

            # Modify header to use 'none' algorithm
            header["alg"] = "none"

            # Encode modified token (no signature)
            modified_header = (
                base64.urlsafe_b64encode(json.dumps(header).encode())
                .decode()
                .rstrip("=")
            )
            modified_payload = (
                base64.urlsafe_b64encode(json.dumps(payload).encode())
                .decode()
                .rstrip("=")
            )

            # Create token with no signature
            none_token = f"{modified_header}.{modified_payload}."

            # Test if server accepts it
            async with self.rate_limiter:
                resp = await self.client.get(
                    url, headers={"Authorization": f"Bearer {none_token}"}
                )

            # Check if request was successful (vulnerability!)
            if resp.status_code < 400:
                return {
                    "vulnerability": "JWT None Algorithm",
                    "severity": "Critical",
                    "url": url,
                    "evidence": f"Server accepted JWT with 'none' algorithm",
                    "impact": "Attacker can forge tokens without knowing the secret key",
                    "remediation": "Reject tokens with 'none' algorithm",
                }

        except Exception as e:
            logger.debug(f"None algorithm test failed: {e}")

        return None

    async def _test_algorithm_confusion(
        self, url: str, token: str
    ) -> Optional[Dict[str, Any]]:
        """
        Test for algorithm confusion (RS256 -> HS256).

        Args:
            url: Target URL
            token: Original JWT token

        Returns:
            Vulnerability finding if vulnerable, None otherwise
        """
        try:
            # Parse token
            parts = token.split(".")
            if len(parts) != 3:
                return None

            header = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))

            # Check if using RS256
            if header.get("alg") == "RS256":
                # Note: Full exploit requires public key
                # This is a detection-only implementation
                logger.info(f"[JWT] Token uses RS256, potential algorithm confusion risk")

                return {
                    "vulnerability": "JWT Algorithm Confusion Risk (RS256->HS256)",
                    "severity": "High",
                    "url": url,
                    "evidence": "Token uses RS256 algorithm. If public key is available, attacker can forge HS256 tokens.",
                    "impact": "Full account takeover if public key is exposed.",
                    "remediation": "Enforce algorithm verification on the server side (reject HS256 if RS256 is expected).",
                }

        except Exception as e:
            logger.debug(f"Algorithm confusion test failed: {e}")

        return None

    async def _test_expired_token_acceptance(
        self, url: str, token: str
    ) -> Optional[Dict[str, Any]]:
        """
        Test if server accepts expired tokens.

        Args:
            url: Target URL
            token: JWT token to test

        Returns:
            Vulnerability finding if vulnerable, None otherwise
        """
        try:
            # Check if token is expired
            if not is_token_expired(token):
                return None

            # Try using expired token
            async with self.rate_limiter:
                resp = await self.client.get(
                    url, headers={"Authorization": f"Bearer {token}"}
                )

            # If server accepts it, that's a vulnerability
            if resp.status_code < 400:
                claims = get_token_claims(token)
                exp = claims.get("exp", "unknown")

                return {
                    "vulnerability": "Expired JWT Accepted",
                    "severity": "High",
                    "url": url,
                    "evidence": f"Server accepted expired token (exp: {exp})",
                    "impact": "Expired tokens can be reused, session management compromised",
                    "remediation": "Implement proper token expiration validation",
                }

        except Exception as e:
            logger.debug(f"Expired token test failed: {e}")

        return None

    async def _test_weak_keys(self, url: str, token: str) -> Optional[Dict[str, Any]]:
        """
        Test for weak signing keys (basic check).

        Args:
            url: Target URL
            token: JWT token

        Returns:
            Vulnerability finding if weak key suspected, None otherwise
        """
        try:
            # Common weak secrets (Top 100 - Extended)
            weak_secrets = [
                # Original secrets
                "secret", "password", "123456", "key", "jwt", "", "123", "1234", "12345", 
                "admin", "test", "demo", "signature", "auth", "token", "supersecret",
                "changeme", "qwerty", "api", "private", "public", "app", "application",
                "service", "backend", "client", "dev", "prod", "staging", "user",
                "root", "master", "access", "signing", "verified", "production", "development",
                "secret123", "password123", "key123", "token123", "auth123", "jwt123",
                "12345678", "123456789", "000000", "111111", "222222", "888888", "999999",
                "company", "project", "system", "internal", "external", "secure", "unsecure",
                "web", "mobile", "api_key", "secret_key", "jwt_secret", "auth_secret",
                "node", "python", "php", "java", "ruby", "golang", "rust", "c++", "csharp",
                "mysql", "postgres", "redis", "mongo", "elasticsearch", "kafka", "rabbitmq",
                # Extended Top 200 most common
                "secretkey", "mysecret", "verysecret", "topsecret", "thekey", "mykey",
                "serverkey", "clientkey", "apikey", "devkey", "prodkey", "testkey",
                "defaultkey", "randomkey", "securekey", "insecurekey", "privatekey",
                "signingkey", "rootkey", "masterkey", "adminkey", "accesskey", "authkey",
                "tokenkey", "jwtkey", "sessionkey", "encryption", "decryption", "hmac",
                "sha256", "sha384", "sha512", "base64", "hex", "default", "config",
                "setting", "value", "param", "data", "payload", "header", "body",
                "letmein", "welcome", "login", "logout", "signin", "signup", "register",
                "forgot", "reset", "change", "update", "verify", "validate", "check",
                "pass", "pwd", "passwd", "passw0rd", "p@ssword", "p@ssw0rd", "P@ssword1",
                "abc123", "abc12345", "qwerty123", "admin123", "root123", "user123",
                "guest", "guest123", "hello", "world", "hello123", "world123", "helloworld",
                "foo", "bar", "foobar", "baz", "qux", "lorem", "ipsum", "dolor",
                "asdf", "asdfgh", "asdfghjk", "zxcv", "zxcvbn", "qazwsx", "1q2w3e",
                "iloveyou", "princess", "sunshine", "letmein", "monkey", "dragon",
                # AWS/Cloud specific
                "aws", "amazon", "ec2", "s3", "lambda", "azure", "gcp", "google",
                "cloud", "cloudkey", "cloudapi", "cloudauth", "cloudsecret",
                # Framework specific
                "django", "flask", "express", "rails", "spring", "laravel", "symfony",
                "react", "angular", "vue", "next", "nuxt", "gatsby", "svelte",
                # Database specific
                "database", "db", "dbkey", "dbsecret", "dbpassword", "dbuser",
                "sql", "nosql", "orm", "query", "table", "column", "row"
            ]
            
            # Load external wordlist if configured (up to 10,000 entries for broader coverage)
            if hasattr(self.settings, 'wordlist_path') and self.settings.wordlist_path:
                try:
                    with open(self.settings.wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
                         # Read first 10,000 lines for comprehensive testing
                         external_secrets = [line.strip() for line in f if line.strip() and not line.startswith('#')][:10000]
                         weak_secrets.extend(external_secrets)
                         logger.info(f"[JWTScanner] Loaded {len(external_secrets)} secrets from external wordlist")
                except Exception as e:
                    logger.warning(f"Failed to load wordlist: {e}")
            
            # Deduplicate while preserving order
            seen = set()
            unique_secrets = []
            for s in weak_secrets:
                if s not in seen:
                    seen.add(s)
                    unique_secrets.append(s)
            weak_secrets = unique_secrets
            logger.debug(f"[JWTScanner] Testing {len(weak_secrets)} unique secrets")

            # Parse token to extract parts and algorithm (FIX: these were undefined)
            parts = token.split(".")
            if len(parts) != 3:
                logger.debug("[JWTScanner] Invalid token format for weak key test")
                return None
            
            header = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
            alg = header.get("alg", "HS256")
            
            # Only test HMAC-based algorithms
            if not alg.startswith("HS"):
                logger.debug(f"[JWTScanner] Skipping weak key test for non-HMAC algorithm: {alg}")
                return None


            # Define CPU-bound task
            def brute_force_worker(secrets, token_parts, algorithm):
                import hmac
                import hashlib
                
                header_b64 = token_parts[0]
                payload_b64 = token_parts[1]
                signature_b64 = token_parts[2]
                message = f"{header_b64}.{payload_b64}".encode()
                
                hash_alg = {
                    "HS256": hashlib.sha256,
                    "HS384": hashlib.sha384,
                    "HS512": hashlib.sha512
                }.get(algorithm)
                
                if not hash_alg:
                    return None

                for secret in secrets:
                    sig = hmac.new(secret.encode(), message, hash_alg).digest()
                    encoded_sig = base64.urlsafe_b64encode(sig).decode().rstrip("=")
                    if encoded_sig == signature_b64:
                        return secret
                return None

            # Offload CPU-bound work to shared ProcessPoolExecutor
            # Only use pool for large secret lists (>100)
            if len(weak_secrets) > 100:
                loop = asyncio.get_running_loop()
                cracked_secret = await loop.run_in_executor(
                    self.get_pool(), 
                    brute_force_worker, 
                    weak_secrets, 
                    parts, 
                    alg
                )
            else:
                # Sync execution for small lists is faster than process overhead
                cracked_secret = brute_force_worker(weak_secrets, parts, alg)

            if cracked_secret:
                return {
                    "vulnerability": "JWT Weak Secret Key",
                    "severity": "Critical",
                    "url": url,
                    "evidence": f"JWT signed with weak secret: '{cracked_secret}'",
                    "impact": "Attacker can forge valid tokens",
                    "remediation": "Use strong, random secret keys (minimum 256 bits)",
                }

        except Exception as e:
            logger.debug(f"Weak key test failed: {e}")

        return None

    async def _save_finding(self, finding: Dict[str, Any]) -> None:
        """Save vulnerability finding via ResultMixin (Thread-Safe & Batching)."""
        try:
            # Map legacy dictionary to architectural standard
            await self.log_result(
                section="jwt",
                url=finding['url'],
                param="",
                payload="", 
                evidence=finding.get('evidence', ''),
                severity=finding.get('severity', 'High'),
                description=f"{finding['vulnerability']}: {finding.get('impact', '')}",
                extra={
                    "vulnerability": finding['vulnerability'],
                    "impact": finding.get('impact', ''),
                    "remediation": finding.get('remediation', '')
                }
            )
        except Exception as e:
            logger.error(f"Failed to save JWT finding: {e}")

