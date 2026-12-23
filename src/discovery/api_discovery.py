"""
API Schema Auto-Discovery.

Probes for API documentation endpoints and parses them to discover
testable API endpoints:
- OpenAPI / Swagger
- GraphQL introspection
- WADL / RAML
- Common API patterns
"""

import json
import logging
import re
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

logger = logging.getLogger(__name__)

# Common API documentation endpoints to probe
API_DOC_PATHS = [
    "/openapi.json", "/openapi.yaml",
    "/swagger.json", "/swagger.yaml",
    "/api-docs", "/api-docs.json",
    "/v1/api-docs", "/v2/api-docs", "/v3/api-docs",
    "/docs", "/redoc",
    "/.well-known/openapi.json",
    "/api/swagger.json",
    "/api/openapi.json",
    "/api/schema",
]

GRAPHQL_PATHS = [
    "/graphql", "/graphiql", "/altair",
    "/api/graphql", "/v1/graphql",
    "/gql", "/query",
]

COMMON_API_PATTERNS = [
    "/api/v1/", "/api/v2/", "/api/v3/",
    "/api/", "/rest/", "/ws/",
    "/api/users", "/api/auth", "/api/login",
    "/api/config", "/api/health", "/api/status",
    "/api/search", "/api/upload",
]


class APIDiscovery:
    """
    Auto-discovers API schemas and endpoints.
    """

    def __init__(self):
        self.discovered_endpoints: Set[str] = set()
        self.schemas: List[Dict[str, Any]] = []
        self.graphql_endpoints: Set[str] = set()

    async def discover(self, base_url: str, client=None) -> Dict[str, Any]:
        """
        Run full API discovery on a base URL.

        Args:
            base_url: Target base URL
            client: HTTP client for making requests

        Returns:
            Dict with discovered endpoints, schemas, and GraphQL info
        """
        if not client:
            return {"endpoints": [], "schemas": [], "graphql": []}

        # Probe for API docs
        schema_endpoints = await self._probe_api_docs(base_url, client)

        # Parse discovered schemas
        for schema_url, schema_data in schema_endpoints:
            endpoints = self._parse_openapi(schema_data, base_url)
            self.discovered_endpoints.update(endpoints)
            self.schemas.append({"url": schema_url, "endpoint_count": len(endpoints)})

        # Probe for GraphQL
        gql_results = await self._probe_graphql(base_url, client)
        self.graphql_endpoints.update(gql_results)

        # Probe common API patterns
        common = await self._probe_common_patterns(base_url, client)
        self.discovered_endpoints.update(common)

        logger.info(
            f"API Discovery: {len(self.discovered_endpoints)} endpoints, "
            f"{len(self.schemas)} schemas, "
            f"{len(self.graphql_endpoints)} GraphQL endpoints"
        )

        return {
            "endpoints": list(self.discovered_endpoints),
            "schemas": self.schemas,
            "graphql_endpoints": list(self.graphql_endpoints),
        }

    async def _probe_api_docs(self, base_url: str, client) -> List[tuple]:
        """Probe for OpenAPI/Swagger documentation endpoints."""
        found = []
        for path in API_DOC_PATHS:
            url = urljoin(base_url, path)
            try:
                resp = await client.get(url)
                if resp and resp.status_code == 200 and resp.text:
                    try:
                        data = json.loads(resp.text)
                        # Check if it looks like OpenAPI
                        if "paths" in data or "openapi" in data or "swagger" in data:
                            logger.info(f"API Discovery: found schema at {url}")
                            found.append((url, data))
                    except json.JSONDecodeError:
                        pass
            except Exception:
                pass
        return found

    def _parse_openapi(self, schema: Dict[str, Any], base_url: str) -> Set[str]:
        """Parse OpenAPI/Swagger schema to extract testable endpoints."""
        endpoints = set()
        paths = schema.get("paths", {})
        
        # Determine base path
        base_path = ""
        if "servers" in schema:
            servers = schema["servers"]
            if servers and isinstance(servers, list):
                base_path = servers[0].get("url", "")
        elif "basePath" in schema:
            base_path = schema["basePath"]

        for path, methods in paths.items():
            full_path = base_path.rstrip("/") + path
            url = urljoin(base_url, full_path)
            
            if isinstance(methods, dict):
                for method in methods:
                    if method.lower() in ("get", "post", "put", "delete", "patch"):
                        # Build URL with example parameters
                        test_url = re.sub(r'\{[^}]+\}', '1', url)
                        endpoints.add(test_url)

                        # Also extract query parameters
                        method_data = methods[method]
                        if isinstance(method_data, dict):
                            params = method_data.get("parameters", [])
                            query_params = []
                            for p in params:
                                if isinstance(p, dict) and p.get("in") == "query":
                                    name = p.get("name", "")
                                    query_params.append(f"{name}=test")
                            if query_params:
                                endpoints.add(f"{test_url}?{'&'.join(query_params)}")

        return endpoints

    async def _probe_graphql(self, base_url: str, client) -> Set[str]:
        """Probe for GraphQL endpoints and attempt introspection."""
        found = set()
        introspection_query = '{"query":"{ __schema { types { name } } }"}'

        for path in GRAPHQL_PATHS:
            url = urljoin(base_url, path)
            try:
                # Try GET with query parameter
                resp = await client.get(f"{url}?query={{__schema{{types{{name}}}}}}")
                if resp and resp.status_code == 200:
                    try:
                        data = json.loads(resp.text)
                        if "data" in data and "__schema" in data.get("data", {}):
                            logger.info(f"API Discovery: GraphQL endpoint at {url}")
                            found.add(url)
                            continue
                    except json.JSONDecodeError:
                        pass

                # Try POST with JSON body
                resp = await client.post(url, content=introspection_query, headers={"Content-Type": "application/json"})
                if resp and resp.status_code == 200:
                    try:
                        data = json.loads(resp.text)
                        if "data" in data:
                            found.add(url)
                    except json.JSONDecodeError:
                        pass
            except Exception:
                pass
        return found

    async def _probe_common_patterns(self, base_url: str, client) -> Set[str]:
        """Probe common API endpoint patterns with SPA soft-404 filtering."""
        found = set()
        soft404_text = ""
        soft404_len = 0
        try:
            b_resp = await client.get(urljoin(base_url, "/v8_nonexistent_soft404_check_9f8a7b"))
            if b_resp and b_resp.status_code == 200 and b_resp.text:
                soft404_text = b_resp.text[:300]
                soft404_len = len(b_resp.text)
        except Exception:
            pass

        for path in COMMON_API_PATTERNS:
            url = urljoin(base_url, path)
            try:
                resp = await client.get(url)
                if resp and resp.status_code in (200, 201, 401, 403):
                    # Skip SPA catch-all soft-404 200 responses
                    if (
                        resp.status_code == 200
                        and soft404_text
                        and resp.text
                        and resp.text[:300] == soft404_text
                        and abs(len(resp.text) - soft404_len) <= 64
                    ):
                        continue
                    found.add(url)
            except Exception:
                pass
        return found
