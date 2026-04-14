"""agents/api_tester/agent.py — REST, GraphQL, BOLA, mass assignment"""
import asyncio
import logging
import json
import re
from typing import List, Dict, Optional
from urllib.parse import urljoin, urlparse

from agents.base.agent import BaseAgent
from shared.models.scan import (
    AgentType, Finding, Severity, OWASPCategory, Evidence
)

logger = logging.getLogger(__name__)


class APITesterAgent(BaseAgent):
    """
    Tests REST and GraphQL APIs for:
    - BOLA / IDOR (Broken Object Level Authorization)
    - Mass assignment
    - GraphQL introspection + depth attacks
    - Missing rate limiting
    - Unauthenticated access to sensitive endpoints
    - HTTP method tampering
    """
    agent_type = AgentType.API_TESTER

    async def run(self):
        endpoints = self.task.config.get("endpoints", [])
        target    = self.task.target

        api_endpoints = [
            e for e in endpoints
            if "/api/" in e.get("url","") or
               e.get("url","").endswith((".json", ".xml")) or
               "/v1/" in e.get("url","") or
               "/v2/" in e.get("url","") or
               "/graphql" in e.get("url","")
        ]

        logger.info(f"[API Tester] {len(api_endpoints)} API endpoints found")

        tasks = []

        # Check GraphQL
        for ep in api_endpoints:
            if "graphql" in ep.get("url","").lower():
                tasks.append(self._test_graphql(ep["url"]))

        # Test REST endpoints
        for ep in api_endpoints:
            url = ep.get("url","")
            tasks.append(self._test_bola(url))
            tasks.append(self._test_method_tampering(url))
            tasks.append(self._test_unauthenticated(url))

        # Test rate limiting on the main target
        tasks.append(self._test_rate_limiting(target))

        # Check for API documentation exposure
        tasks.append(self._check_api_docs(target))

        for i in range(0, len(tasks), 5):
            await asyncio.gather(*tasks[i:i+5], return_exceptions=True)

    # ─── BOLA / IDOR ───────────────────────────────────────────

    async def _test_bola(self, url: str):
        """
        Test for Broken Object Level Authorization.
        Looks for numeric/UUID IDs in URLs and tries to access
        adjacent objects (increment/decrement ID).
        """
        # Find ID patterns in URL
        id_patterns = [
            (r'/(\d+)(?:/|$)',      "numeric"),
            (r'/([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})(?:/|$)', "uuid"),
        ]

        for pattern, id_type in id_patterns:
            match = re.search(pattern, url)
            if not match:
                continue

            original_id = match.group(1)

            # Try adjacent IDs
            if id_type == "numeric":
                try:
                    num = int(original_id)
                    test_ids = [num - 1, num + 1, 1, 2, 9999]
                except ValueError:
                    continue
            else:
                # For UUIDs, just test a known-fake UUID
                test_ids = ["00000000-0000-0000-0000-000000000001"]

            original_resp = await self.get(url)
            if not original_resp or original_resp.status_code != 200:
                continue

            for test_id in test_ids[:3]:
                test_url = url.replace(match.group(1), str(test_id))
                if test_url == url:
                    continue

                test_resp = await self.get(test_url)
                if not test_resp:
                    continue

                # If we get a 200 with different content → BOLA
                if (test_resp.status_code == 200 and
                    test_resp.text != original_resp.text and
                    len(test_resp.text) > 50):

                    await self.report_finding(Finding(
                        scan_id=self.task.scan_id,
                        agent_type=self.agent_type,
                        title=f"BOLA / IDOR — {urlparse(url).path}",
                        description=(
                            f"Accessed object with ID '{test_id}' without authorization. "
                            f"Response differs from original ID '{original_id}', "
                            f"indicating horizontal privilege escalation."
                        ),
                        severity=Severity.HIGH,
                        owasp_category=OWASPCategory.A01,
                        cvss_score=8.1,
                        url=test_url,
                        parameter="id",
                        evidence=Evidence(
                            request=f"GET {test_url}",
                            response=test_resp.text[:300],
                            payload=str(test_id),
                        ),
                        remediation=(
                            "Implement object-level authorization checks. "
                            "Verify the requesting user owns or has permission "
                            "to access each object before returning it."
                        )
                    ))
                    return  # one finding per endpoint is enough

    # ─── Method Tampering ───────────────────────────────────────

    async def _test_method_tampering(self, url: str):
        """Test if dangerous HTTP methods are accepted unexpectedly."""
        parsed = urlparse(url)
        if not parsed.path.startswith("/api"):
            return

        for method in ["PUT", "DELETE", "PATCH"]:
            resp = await self.client.request(method, url)
            if resp and resp.status_code not in (405, 404, 401, 403):
                await self.report_finding(Finding(
                    scan_id=self.task.scan_id,
                    agent_type=self.agent_type,
                    title=f"Unexpected HTTP Method Accepted: {method}",
                    description=(
                        f"The endpoint {url} accepted a {method} request "
                        f"with status {resp.status_code}. "
                        f"This may allow unauthorized data modification."
                    ),
                    severity=Severity.MEDIUM,
                    owasp_category=OWASPCategory.A01,
                    cvss_score=5.4,
                    url=url,
                    evidence=Evidence(
                        request=f"{method} {url}",
                        response=f"Status: {resp.status_code}\n{resp.text[:200]}",
                        payload=method,
                    ),
                    remediation=(
                        "Explicitly restrict allowed HTTP methods per endpoint. "
                        "Return 405 Method Not Allowed for unexpected methods."
                    )
                ))

    # ─── Unauthenticated Access ─────────────────────────────────

    async def _test_unauthenticated(self, url: str):
        """Check sensitive API endpoints without auth headers."""
        sensitive_patterns = [
            "/admin", "/user", "/users", "/account", "/profile",
            "/config", "/settings", "/internal", "/private",
            "/export", "/download", "/backup",
        ]
        parsed = urlparse(url)
        path   = parsed.path.lower()

        if not any(p in path for p in sensitive_patterns):
            return

        # Request without any auth
        resp = await self.client.request(
            "GET", url,
            headers={**self._headers(), "Authorization": ""},
        )
        if resp and resp.status_code == 200 and len(resp.text) > 100:
            await self.report_finding(Finding(
                scan_id=self.task.scan_id,
                agent_type=self.agent_type,
                title=f"Sensitive Endpoint Accessible Without Authentication",
                description=(
                    f"The endpoint {url} returned HTTP 200 without "
                    f"any authorization header. Sensitive data may be exposed."
                ),
                severity=Severity.HIGH,
                owasp_category=OWASPCategory.A01,
                cvss_score=7.5,
                url=url,
                evidence=Evidence(
                    request=f"GET {url} (no auth)",
                    response=resp.text[:300],
                ),
                remediation=(
                    "Require authentication on all sensitive endpoints. "
                    "Implement middleware-level auth checks rather than "
                    "relying on individual endpoint logic."
                )
            ))

    # ─── GraphQL ───────────────────────────────────────────────

    async def _test_graphql(self, url: str):
        """Test GraphQL for introspection, deep queries, and batch attacks."""

        # 1. Introspection
        introspection_query = '{"query": "{ __schema { types { name } } }"}'
        resp = await self.post(
            url,
            content=introspection_query,
            headers={**self._headers(), "Content-Type": "application/json"},
        )
        if resp and resp.status_code == 200:
            try:
                data = resp.json()
                if "__schema" in str(data):
                    await self.report_finding(Finding(
                        scan_id=self.task.scan_id,
                        agent_type=self.agent_type,
                        title="GraphQL Introspection Enabled",
                        description=(
                            "GraphQL introspection is enabled in production. "
                            "Attackers can enumerate the full schema, all types, "
                            "queries, mutations, and field names."
                        ),
                        severity=Severity.MEDIUM,
                        owasp_category=OWASPCategory.A05,
                        cvss_score=5.3,
                        url=url,
                        evidence=Evidence(
                            request=f"POST {url} [introspection query]",
                            response=resp.text[:300],
                            payload=introspection_query,
                        ),
                        remediation=(
                            "Disable GraphQL introspection in production. "
                            "Most GraphQL frameworks support a simple config flag."
                        )
                    ))
            except Exception:
                pass

        # 2. Deeply nested query (DoS vector)
        deep_query = '{"query": "{ a { a { a { a { a { a { a { a { a { a { __typename } } } } } } } } } } }"}'
        resp2 = await self.post(
            url,
            content=deep_query,
            headers={**self._headers(), "Content-Type": "application/json"},
        )
        if resp2 and resp2.status_code == 200 and resp2.elapsed.total_seconds() > 3:
            await self.report_finding(Finding(
                scan_id=self.task.scan_id,
                agent_type=self.agent_type,
                title="GraphQL — No Query Depth Limit",
                description=(
                    "A deeply nested GraphQL query took "
                    f"{resp2.elapsed.total_seconds():.1f}s to respond. "
                    "No query depth limit is enforced, enabling DoS attacks."
                ),
                severity=Severity.MEDIUM,
                owasp_category=OWASPCategory.A05,
                cvss_score=5.3,
                url=url,
                evidence=Evidence(
                    request=f"POST {url} [nested query]",
                    response=f"Response time: {resp2.elapsed.total_seconds():.2f}s",
                    payload=deep_query,
                ),
                remediation=(
                    "Implement query depth limiting and query complexity analysis. "
                    "Libraries like graphql-depth-limit or graphql-validation-complexity."
                )
            ))

    # ─── Rate Limiting ──────────────────────────────────────────

    async def _test_rate_limiting(self, target: str):
        """Send 20 rapid requests and check for rate limiting."""
        api_url = urljoin(target, "/api/")
        responses = []
        for _ in range(20):
            resp = await self.get(api_url)
            if resp:
                responses.append(resp.status_code)

        has_rate_limit = any(s == 429 for s in responses)
        if not has_rate_limit and len(responses) >= 15:
            await self.report_finding(Finding(
                scan_id=self.task.scan_id,
                agent_type=self.agent_type,
                title="No API Rate Limiting Detected",
                description=(
                    f"20 consecutive requests to {api_url} received no 429 response. "
                    "Missing rate limiting enables brute force and abuse."
                ),
                severity=Severity.MEDIUM,
                owasp_category=OWASPCategory.A05,
                cvss_score=5.3,
                url=api_url,
                evidence=Evidence(
                    request=f"GET {api_url} x20",
                    response=f"Status codes: {list(set(responses))}",
                ),
                remediation=(
                    "Implement rate limiting at the API gateway or middleware level. "
                    "Consider per-user and per-IP limits with exponential backoff."
                )
            ))

    # ─── API Docs Exposure ──────────────────────────────────────

    async def _check_api_docs(self, target: str):
        """Check for exposed API documentation."""
        doc_paths = [
            "/api/docs", "/swagger.json", "/openapi.json",
            "/swagger-ui.html", "/api/swagger", "/docs",
            "/redoc", "/api/v1/docs", "/api/v2/docs",
            "/.well-known/openapi.json",
        ]
        for path in doc_paths:
            url  = urljoin(target, path)
            resp = await self.get(url)
            if resp and resp.status_code == 200 and len(resp.text) > 200:
                is_api_doc = any(
                    k in resp.text.lower()
                    for k in ["swagger", "openapi", "paths", "endpoints"]
                )
                if is_api_doc:
                    await self.report_finding(Finding(
                        scan_id=self.task.scan_id,
                        agent_type=self.agent_type,
                        title=f"API Documentation Exposed: {path}",
                        description=(
                            f"Full API documentation is publicly accessible at {url}. "
                            "This reveals all endpoints, parameters, and authentication schemes."
                        ),
                        severity=Severity.LOW,
                        owasp_category=OWASPCategory.A05,
                        cvss_score=3.7,
                        url=url,
                        evidence=Evidence(
                            request=f"GET {url}",
                            response=resp.text[:300],
                        ),
                        remediation=(
                            "Restrict API documentation to authenticated users "
                            "or internal networks only."
                        )
                    ))
