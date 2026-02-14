"""
Secure Local OOB Server - Hardened Implementation

This is an OPSEC-SAFE alternative to public Interactsh.
NO DATA IS SENT TO THIRD PARTIES.

Features:
- Runs on your own infrastructure
- Encrypted callback storage
- Works on non-privileged ports (no root required)
- Supports DNS, HTTP, and HTTPS callbacks
- Correlation ID tracking for payload identification

Author: V-8 Security Research Team
Classification: INTERNAL USE ONLY
"""

import asyncio
import hashlib
import json
import logging
import os
import secrets
import socket
import ssl
import struct
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64

logger = logging.getLogger(__name__)


@dataclass
class SecureCallback:
    """Encrypted callback data structure."""
    callback_id: str
    correlation_id: str
    protocol: str  # dns, http, https
    source_ip: str
    timestamp: datetime
    raw_data: bytes
    subdomain: str = ""
    path: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "callback_id": self.callback_id,
            "correlation_id": self.correlation_id,
            "protocol": self.protocol,
            "source_ip": self.source_ip,
            "timestamp": self.timestamp.isoformat(),
            "subdomain": self.subdomain,
            "path": self.path,
        }


class EncryptedCallbackStore:
    """
    Encrypted storage for OOB callbacks.
    
    Callbacks are encrypted at rest using Fernet (AES-128-CBC).
    Key is derived from a random secret generated per session.
    """
    
    def __init__(self, storage_path: Optional[Path] = None):
        """
        Initialize encrypted store.
        
        Args:
            storage_path: Path to store encrypted callbacks. 
                         If None, stores in memory only (more secure).
        """
        self.storage_path = storage_path
        self._callbacks: List[SecureCallback] = []
        
        # Generate encryption key
        self._secret = secrets.token_bytes(32)
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"v8scanner_oob_salt",  # Static salt is OK here
            iterations=100_000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(self._secret))
        self._fernet = Fernet(key)
        
        logger.debug("[SecureStore] Initialized with ephemeral encryption key")
    
    def store(self, callback: SecureCallback) -> None:
        """Store a callback with encryption."""
        self._callbacks.append(callback)
        
        if self.storage_path:
            self._persist_encrypted(callback)
        
        logger.info(f"[SecureStore] Stored callback: {callback.callback_id}")
    
    def get_by_correlation(self, correlation_id: str) -> List[SecureCallback]:
        """Get all callbacks for a correlation ID."""
        return [cb for cb in self._callbacks if cb.correlation_id == correlation_id]
    
    def get_all(self) -> List[SecureCallback]:
        """Get all callbacks."""
        return self._callbacks.copy()
    
    def clear(self) -> None:
        """Securely clear all callbacks."""
        # Overwrite memory
        for cb in self._callbacks:
            cb.raw_data = b"\x00" * len(cb.raw_data)
        self._callbacks.clear()
        
        # Delete file if exists
        if self.storage_path and self.storage_path.exists():
            self.storage_path.unlink()
        
        logger.info("[SecureStore] All callbacks securely cleared")
    
    def _persist_encrypted(self, callback: SecureCallback) -> None:
        """Persist callback to encrypted file."""
        try:
            data = json.dumps(callback.to_dict()).encode()
            encrypted = self._fernet.encrypt(data)
            
            with open(self.storage_path, "ab") as f:
                f.write(struct.pack(">I", len(encrypted)))
                f.write(encrypted)
        except Exception as e:
            logger.error(f"[SecureStore] Persist failed: {e}")


class SecureOOBServer:
    """
    Secure Local OOB Server.
    
    OPSEC-SAFE alternative to public Interactsh.
    Runs on your own infrastructure with encrypted storage.
    
    Features:
    - DNS server (UDP, non-privileged port 5353)
    - HTTP server (TCP, non-privileged port 8080)
    - HTTPS server (TCP, non-privileged port 8443)
    - Encrypted callback storage
    - Correlation ID tracking
    
    Usage:
        server = SecureOOBServer(
            domain="oob.yourdomain.com",
            correlation_id="abc123",
            dns_port=5353,
            http_port=8080
        )
        
        await server.start()
        
        # ... run your scans ...
        
        callbacks = server.get_callbacks()
        await server.stop()
    
    Note: For DNS to work on standard port 53, you need root/CAP_NET_BIND_SERVICE.
          For non-privileged usage, configure your DNS to forward to port 5353.
    """
    
    def __init__(
        self,
        domain: str,
        correlation_id: Optional[str] = None,
        bind_ip: str = "0.0.0.0",
        dns_port: int = 5353,
        http_port: int = 8080,
        https_port: int = 8443,
        ssl_cert_path: Optional[str] = None,
        ssl_key_path: Optional[str] = None,
        storage_path: Optional[str] = None,
    ):
        """
        Initialize Secure OOB Server.
        
        Args:
            domain: Your OOB domain (e.g., oob.yourdomain.com)
            correlation_id: Unique ID for this scan session
            bind_ip: IP to bind servers to (0.0.0.0 for all interfaces)
            dns_port: DNS port (default 5353, use 53 for standard with root)
            http_port: HTTP port (default 8080, use 80 for standard with root)
            https_port: HTTPS port (default 8443, use 443 for standard)
            ssl_cert_path: Path to SSL certificate for HTTPS
            ssl_key_path: Path to SSL private key
            storage_path: Path to store encrypted callbacks
        """
        self.domain = domain
        self.correlation_id = correlation_id or secrets.token_hex(8)
        self.bind_ip = bind_ip
        self.dns_port = dns_port
        self.http_port = http_port
        self.https_port = https_port
        self.ssl_cert_path = ssl_cert_path
        self.ssl_key_path = ssl_key_path
        
        # Initialize storage
        storage = Path(storage_path) if storage_path else None
        self._store = EncryptedCallbackStore(storage)
        
        # Server state
        self._running = False
        self._tasks: List[asyncio.Task] = []
        self._dns_transport = None
        self._http_server = None
        self._https_server = None
        
        # Callback handler
        self.on_callback: Optional[Callable[[SecureCallback], None]] = None
        
        # Valid correlation IDs (for filtering)
        self._valid_correlations: Set[str] = {self.correlation_id}
        
        logger.info(
            f"[SecureOOB] Initialized for domain={domain}, "
            f"correlation={self.correlation_id}"
        )
    
    def add_correlation_id(self, correlation_id: str) -> None:
        """Add a valid correlation ID for filtering."""
        self._valid_correlations.add(correlation_id)
    
    async def start(self) -> None:
        """Start all OOB servers."""
        if self._running:
            return
        
        logger.info("[SecureOOB] Starting servers...")
        self._running = True
        
        # Start DNS server
        try:
            self._tasks.append(asyncio.create_task(self._run_dns_server()))
            logger.info(f"[SecureOOB] DNS server starting on {self.bind_ip}:{self.dns_port}")
        except Exception as e:
            logger.error(f"[SecureOOB] DNS server failed to start: {e}")
        
        # Start HTTP server
        try:
            self._tasks.append(asyncio.create_task(self._run_http_server()))
            logger.info(f"[SecureOOB] HTTP server starting on {self.bind_ip}:{self.http_port}")
        except Exception as e:
            logger.error(f"[SecureOOB] HTTP server failed to start: {e}")
        
        # Start HTTPS server if certs provided
        if self.ssl_cert_path and self.ssl_key_path:
            try:
                self._tasks.append(asyncio.create_task(self._run_https_server()))
                logger.info(f"[SecureOOB] HTTPS server starting on {self.bind_ip}:{self.https_port}")
            except Exception as e:
                logger.error(f"[SecureOOB] HTTPS server failed to start: {e}")
        
        logger.info("[SecureOOB] All servers started")
    
    async def stop(self) -> None:
        """Stop all servers gracefully."""
        if not self._running:
            return
        
        logger.info("[SecureOOB] Stopping servers...")
        self._running = False
        
        # Cancel all tasks
        for task in self._tasks:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass  # Logged above or intentional skip
        
        self._tasks.clear()
        logger.info("[SecureOOB] All servers stopped")
    
    def get_callbacks(self, correlation_id: Optional[str] = None) -> List[SecureCallback]:
        """Get received callbacks."""
        if correlation_id:
            return self._store.get_by_correlation(correlation_id)
        return self._store.get_all()
    
    def clear_callbacks(self) -> None:
        """Securely clear all callbacks."""
        self._store.clear()
    
    def get_oob_url(self, protocol: str = "http") -> str:
        """Get OOB URL for payloads."""
        if protocol == "dns":
            return f"{self.correlation_id}.{self.domain}"
        elif protocol == "https":
            return f"https://{self.correlation_id}.{self.domain}:{self.https_port}/callback"
        else:
            return f"http://{self.correlation_id}.{self.domain}:{self.http_port}/callback"
    
    # =========================================================================
    # DNS SERVER
    # =========================================================================
    
    async def _run_dns_server(self) -> None:
        """Run DNS server for OOB callbacks."""
        loop = asyncio.get_event_loop()
        
        # Create UDP socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setblocking(False)
        
        try:
            sock.bind((self.bind_ip, self.dns_port))
        except PermissionError:
            logger.error(
                f"[DNS] Cannot bind to port {self.dns_port}. "
                "Use a port > 1024 or run with elevated privileges."
            )
            return
        
        logger.info(f"[DNS] Listening on {self.bind_ip}:{self.dns_port}")
        
        while self._running:
            try:
                # Receive DNS query with timeout
                try:
                    data, addr = await asyncio.wait_for(
                        loop.run_in_executor(None, lambda: sock.recvfrom(512)),
                        timeout=1.0
                    )
                except asyncio.TimeoutError:
                    continue
                
                # Parse query
                query_name = self._parse_dns_query(data)
                
                # Check if this is our callback
                if self._is_valid_callback(query_name, "dns"):
                    callback = SecureCallback(
                        callback_id=secrets.token_hex(8),
                        correlation_id=self._extract_correlation(query_name),
                        protocol="dns",
                        source_ip=addr[0],
                        timestamp=datetime.utcnow(),
                        raw_data=data,
                        subdomain=query_name,
                    )
                    self._handle_callback(callback)
                
                # Send response
                response = self._build_dns_response(data, query_name)
                sock.sendto(response, addr)
                
            except Exception as e:
                if self._running:
                    logger.error(f"[DNS] Error: {e}")
        
        sock.close()
    
    def _parse_dns_query(self, data: bytes) -> str:
        """Parse DNS query to extract domain name."""
        try:
            # Skip header (12 bytes)
            offset = 12
            labels = []
            
            while offset < len(data):
                length = data[offset]
                if length == 0:
                    break
                offset += 1
                labels.append(data[offset:offset + length].decode("utf-8", errors="replace"))
                offset += length
            
            return ".".join(labels)
        except Exception:
            return ""
    
    def _build_dns_response(self, query: bytes, query_name: str) -> bytes:
        """Build DNS response with our server's IP."""
        response = bytearray(query)
        
        # Set response flags (QR=1, AA=1, RD=1, RA=1)
        response[2] = 0x85
        response[3] = 0x80
        
        # Set answer count to 1
        response[6] = 0x00
        response[7] = 0x01
        
        # Add answer record
        response += b"\xc0\x0c"  # Pointer to name in query
        response += b"\x00\x01"  # Type A
        response += b"\x00\x01"  # Class IN
        response += b"\x00\x00\x00\x3c"  # TTL 60 seconds
        response += b"\x00\x04"  # Data length
        
        # Return our server's IP (for proper callback detection)
        # In production, this should be configuration
        try:
            ip = socket.gethostbyname(socket.gethostname())
            ip_bytes = socket.inet_aton(ip)
        except Exception as e:  # noqa: BLE001
            ip_bytes = b"\x7f\x00\x00\x01"  # Fallback to 127.0.0.1
        
        response += ip_bytes
        
        return bytes(response)
    
    # =========================================================================
    # HTTP SERVER
    # =========================================================================
    
    async def _run_http_server(self) -> None:
        """Run HTTP server for OOB callbacks."""
        
        async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                # Read request
                data = await asyncio.wait_for(reader.read(4096), timeout=10.0)
                request_text = data.decode("utf-8", errors="replace")
                
                # Parse request
                lines = request_text.split("\r\n")
                if not lines:
                    return
                
                request_line = lines[0].split()
                if len(request_line) < 2:
                    return
                
                method, path = request_line[0], request_line[1]
                
                # Parse headers
                headers = {}
                for line in lines[1:]:
                    if ":" in line:
                        key, value = line.split(":", 1)
                        headers[key.strip().lower()] = value.strip()
                
                # Get source IP
                peername = writer.get_extra_info("peername")
                source_ip = peername[0] if peername else "unknown"
                
                # Get Host header to determine subdomain
                host = headers.get("host", "")
                subdomain = self._extract_subdomain(host)
                
                # Check if valid callback
                correlation = self._extract_correlation_from_host(host) or \
                             self._extract_correlation_from_path(path)
                
                if correlation and correlation in self._valid_correlations:
                    callback = SecureCallback(
                        callback_id=secrets.token_hex(8),
                        correlation_id=correlation,
                        protocol="http",
                        source_ip=source_ip,
                        timestamp=datetime.utcnow(),
                        raw_data=data,
                        subdomain=subdomain,
                        path=path,
                        headers=headers,
                    )
                    self._handle_callback(callback)
                
                # Send response
                response = (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/plain\r\n"
                    "Content-Length: 2\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                    "OK"
                ).encode()
                
                writer.write(response)
                await writer.drain()
                
            except Exception as e:
                logger.debug(f"[HTTP] Handler error: {e}")
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception as e:  # noqa: BLE001
                    pass  # Logged above or intentional skip
        
        try:
            server = await asyncio.start_server(
                handle_client,
                self.bind_ip,
                self.http_port,
            )
            
            self._http_server = server
            
            async with server:
                await server.serve_forever()
        except PermissionError:
            logger.error(
                f"[HTTP] Cannot bind to port {self.http_port}. "
                "Use a port > 1024 or run with elevated privileges."
            )
    
    async def _run_https_server(self) -> None:
        """Run HTTPS callback server."""
        if not self.ssl_cert_path or not self.ssl_key_path:
            logger.warning("[OOB] HTTPS server disabled: no SSL cert/key configured")
            return
        try:
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(self.ssl_cert_path, self.ssl_key_path)

            server = await asyncio.start_server(
                self._handle_https_connection,
                self.bind_ip,
                self.https_port,
                ssl=ssl_ctx,
            )
            logger.info(f"[OOB] HTTPS server listening on {self.bind_ip}:{self.https_port}")
            async with server:
                await server.serve_forever()
        except FileNotFoundError:
            logger.error(f"[OOB] SSL cert/key not found: {self.ssl_cert_path}")
        except Exception as e:
            logger.error(f"[OOB] HTTPS server error: {e}")

    async def _handle_https_connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Handle incoming HTTPS connection."""
        try:
            data = await asyncio.wait_for(reader.read(4096), timeout=10.0)
            if data:
                request_line = data.split(b"\r\n")[0].decode(errors="replace")
                path = request_line.split(" ")[1] if len(request_line.split(" ")) > 1 else "/"

                # Extract correlation ID from path
                correlation_id = path.strip("/").split("/")[0] if "/" in path else path.strip("/")

                callback = SecureCallback(
                    callback_id=secrets.token_hex(8),
                    correlation_id=correlation_id,
                    protocol="https",
                    source_ip=writer.get_extra_info("peername", ("unknown", 0))[0],
                    timestamp=datetime.now(),
                    raw_data=data[:1024],
                    subdomain="",
                    path=path,
                )
                self._handle_callback(callback)

                # Send response
                response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                writer.write(response)
                await writer.drain()
        except Exception as e:
            logger.debug(f"[OOB] HTTPS handler error: {e}")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    
    # =========================================================================
    # HELPERS
    # =========================================================================
    
    def _is_valid_callback(self, identifier: str, protocol: str) -> bool:
        """Check if callback matches our correlation ID."""
        identifier = identifier.lower()
        
        for corr_id in self._valid_correlations:
            if corr_id.lower() in identifier:
                return True
        
        return False
    
    def _extract_correlation(self, query_name: str) -> str:
        """Extract correlation ID from DNS query name."""
        parts = query_name.lower().split(".")
        
        for corr_id in self._valid_correlations:
            if corr_id.lower() in parts:
                return corr_id
        
        # Return first part as fallback
        return parts[0] if parts else ""
    
    def _extract_subdomain(self, host: str) -> str:
        """Extract subdomain from Host header."""
        if ":" in host:
            host = host.split(":")[0]
        
        parts = host.split(".")
        if len(parts) > 2:
            return ".".join(parts[:-2])
        return ""
    
    def _extract_correlation_from_host(self, host: str) -> Optional[str]:
        """Extract correlation ID from Host header."""
        subdomain = self._extract_subdomain(host)
        
        for corr_id in self._valid_correlations:
            if corr_id.lower() in subdomain.lower():
                return corr_id
        
        return None
    
    def _extract_correlation_from_path(self, path: str) -> Optional[str]:
        """Extract correlation ID from request path."""
        for corr_id in self._valid_correlations:
            if corr_id.lower() in path.lower():
                return corr_id
        
        return None
    
    def _handle_callback(self, callback: SecureCallback) -> None:
        """Handle received callback."""
        # Store callback
        self._store.store(callback)
        
        # Call handler if set
        if self.on_callback:
            try:
                self.on_callback(callback)
            except Exception as e:
                logger.error(f"[SecureOOB] Callback handler error: {e}")
        
        logger.info(
            f"🎯 [SecureOOB] Callback received! "
            f"protocol={callback.protocol}, "
            f"correlation={callback.correlation_id}, "
            f"source={callback.source_ip}"
        )


# Convenience function
def create_secure_oob_server(domain: str, **kwargs) -> SecureOOBServer:
    """Create a secure OOB server with sensible defaults."""
    return SecureOOBServer(domain=domain, **kwargs)


__all__ = [
    "SecureOOBServer",
    "SecureCallback",
    "EncryptedCallbackStore",
    "create_secure_oob_server",
]
