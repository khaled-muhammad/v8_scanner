"""
Security utilities for V8 Scanner.
This module contains security-related functionality and vulnerability detection.
"""

import ipaddress
import json
import logging
import secrets
import string
from urllib.parse import urlparse

from .config_utils import load_config

# Try to import bcrypt for password hashing
try:
    import bcrypt
    BCRYPT_AVAILABLE = True
except ImportError:
    BCRYPT_AVAILABLE = False
    logging.warning("bcrypt not available. Password hashing will use fallback method.")

# Try to import yara, but provide a fallback if it's not available
try:
    import yara

    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False
    logging.warning(
        "YARA library not available. Some vulnerability detection features will be limited."
    )

__all__ = [
    "RuleEngine",
    "is_private_host",
    "generate_secure_token",
    "hash_password",
    "verify_password",
]


class RuleEngine:
    """
    YARA-based rule engine for detecting vulnerabilities in responses.
    """

    def __init__(self, yara_custom_rules=None):
        self.rules = {}
        if YARA_AVAILABLE:
            self.rules = self.load_rules(yara_custom_rules)
        else:
            logging.warning("RuleEngine initialized without YARA support")

    def load_rules(self, yara_custom_rules=None):
        """
        Load built-in and custom YARA rules for vulnerability detection.

        Args:
            yara_custom_rules (dict): Custom YARA rules from configuration

        Returns:
            dict: Compiled YARA rules
        """
        rules = {
            "sql_injection": yara.compile(
                source="""
                rule SQLi
                {
                    strings:
                        $sql1 = "syntax error"
                        $sql2 = "mysql_fetch"
                        $sql3 = "You have an error in your SQL syntax"
                        $sql4 = "Unclosed quotation mark"
                    condition:
                        any of them
                }
            """
            ),
            "xss": yara.compile(
                source="""
                rule XSS
                {
                    strings:
                        $xss1 = "<script>alert("
                        $xss2 = "onerror=alert("
                        $xss3 = "<svg/onload=alert("
                    condition:
                        any of them
                }
            """
            ),
            "lfi": yara.compile(
                source="""
                rule LFI
                {
                    strings:
                        $lfi1 = "root:x:0:0:"
                        $lfi2 = "/etc/passwd"
                        $lfi3 = "boot.ini"
                    condition:
                        any of them
                }
            """
            ),
        }
        # Merge custom rules provided in configuration
        if yara_custom_rules is None:
            try:
                config_data = load_config("config.json")
                if config_data:
                    yara_custom_rules = config_data.get("yara_custom_rules", {})
                    logging.info(
                        f"Loaded {len(yara_custom_rules)} custom YARA rules from config"
                    )
                else:
                    logging.warning("Config data is empty. Using default rules only.")
                    yara_custom_rules = {}
            except FileNotFoundError:
                logging.warning("config.json file not found. Using default rules only.")
                yara_custom_rules = {}
            except json.JSONDecodeError:
                logging.error(
                    "config.json contains invalid JSON. Using default rules only."
                )
                yara_custom_rules = {}
            except Exception as e:
                logging.error(
                    f"Unexpected error loading config: {e}. Using default rules only."
                )
                yara_custom_rules = {}

        # Add custom rules with error handling for each rule
        for name, rule_str in yara_custom_rules.items():
            try:
                rules[name] = yara.compile(source=rule_str)
                logging.debug(f"Compiled custom YARA rule: {name}")
            except Exception as e:
                logging.error(f"Failed to compile YARA rule '{name}': {e}")
                # Continue with other rules
        return rules

    def apply_response_rules(self, response_text):
        """
        Apply YARA rules to detect vulnerabilities in response text.
        Provides a basic fallback detection if YARA is not available.

        Args:
            response_text (str): HTTP response text to analyze

        Returns:
            list: Names of matched vulnerability rules
        """
        vulnerabilities = []

        if not YARA_AVAILABLE:
            # Basic fallback detection without YARA
            response_lower = response_text.lower()

            # Simple pattern matching as fallback
            if any(
                term in response_lower
                for term in ["syntax error", "mysql_fetch", "sql syntax"]
            ):
                vulnerabilities.append("sql_injection")

            if any(
                term in response_lower for term in ["<script>", "onerror=", "onload="]
            ):
                vulnerabilities.append("xss")

            if any(
                term in response_lower
                for term in ["root:x:0:0:", "/etc/passwd", "boot.ini"]
            ):
                vulnerabilities.append("lfi")

            return vulnerabilities

        # Standard YARA-based detection
        for name, rule in self.rules.items():
            try:
                matches = rule.match(data=response_text)
                if matches:
                    vulnerabilities.append(name)
            except Exception as e:
                logging.error(f"YARA rule '{name}' failed: {e}")

        return vulnerabilities


def is_private_host(url_or_host: str) -> bool:
    """
    Return True if the given URL or hostname resolves to a private/local address pattern.
    Works by parsing the host part of a URL and checking IP ranges. If hostname is not an IP,
    returns False (caller may choose DNS resolution if desired).

    Args:
        url_or_host (str): URL or hostname to check

    Returns:
        bool: True if host is private, False otherwise
    """
    try:
        # If full URL, parse
        parsed = urlparse(url_or_host)
        host = parsed.hostname or url_or_host
        # If host is IP literal
        try:
            ip = ipaddress.ip_address(host)
            return ip.is_private or ip.is_loopback or ip.is_link_local
        except Exception:
            # Not an IP literal -> best-effort: check for localhost string or numeric prefixes
            host_l = host.lower()
            if host_l in ("localhost", "127.0.0.1", "0.0.0.0"):
                return True
            return False
    except Exception:
        return False


def generate_secure_token(length: int = 32) -> str:
    """
    Generate a cryptographically secure random token.
    
    Args:
        length (int): Length of the token to generate (default: 32)
    
    Returns:
        str: Secure random token string
    """
    # Use URL-safe characters (letters, digits, - and _)
    alphabet = string.ascii_letters + string.digits + '-_'
    return ''.join(secrets.choice(alphabet) for _ in range(length))


def hash_password(password: str) -> str:
    """
    Hash a password using bcrypt.
    
    Args:
        password (str): Plain text password to hash
    
    Returns:
        str: Hashed password
    """
    if not BCRYPT_AVAILABLE:
        # Fallback: Use simple hash (NOT SECURE - only for development)
        import hashlib
        logging.warning("Using insecure password hashing fallback. Install bcrypt for production.")
        salt = secrets.token_hex(16)
        hashed = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100000)
        return f"fallback:{salt}:{hashed.hex()}"
    
    # Use bcrypt for secure hashing
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed.decode('utf-8')


def verify_password(password: str, hashed: str) -> bool:
    """
    Verify a password against its hash.
    
    Args:
        password (str): Plain text password to verify
        hashed (str): Hashed password to verify against
    
    Returns:
        bool: True if password matches, False otherwise
    """
    if hashed.startswith("fallback:"):
        # Handle fallback hash
        import hashlib
        try:
            _, salt, stored_hash = hashed.split(":", 2)
            computed_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100000)
            return computed_hash.hex() == stored_hash
        except Exception as e:
            logging.error(f"Failed to verify fallback password: {e}")
            return False
    
    if not BCRYPT_AVAILABLE:
        logging.error("Cannot verify bcrypt password without bcrypt library")
        return False
    
    try:
        return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))
    except Exception as e:
        logging.error(f"Password verification failed: {e}")
        return False

