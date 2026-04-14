"""agents/business_logic/agent.py — IDOR, race conditions, workflow bypass"""
import asyncio
import logging
import re
from typing import List, Dict, Optional
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse

from agents.base.agent import BaseAgent
from shared.models.scan import (
    AgentType, Finding, Severity, OWASPCategory, Evidence
)

logger = logging.getLogger(__name__)


class BusinessLogicAgent(BaseAgent):
    """
    Tests business logic vulnerabilities:
    - IDOR via parameter tampering
    - Race conditions on critical operations
    - Workflow step skipping
    - Price / quantity manipulation
    - Privilege escalation via role parameter
    - Mass assignment via extra parameters
    """
    agent_type = AgentType.BUSINESS_LOGIC

    async def run(self):
        endpoints = self.task.config.get("endpoints", [])
        forms     = self.task.config.get("forms", [])
        target    = self.task.target

        tasks = []

        # IDOR tests on all endpoints with IDs
        for ep in endpoints:
            url = ep.get("url", "")
            if re.search(r'/\d+', url) or re.search(r'/[a-f0-9-]{36}', url):
                tasks.append(self._test_idor(url))

        # Price/quantity manipulation on forms
        for form in forms:
            inputs = form.get("inputs", [])
            if any(k in " ".join(inputs).lower()
                   for k in ["price","amount","qty","quantity","total","cost"]):
                tasks.append(self._test_price_manipulation(form))

            # Privilege escalation via role parameter
            if any(k in " ".join(inputs).lower()
                   for k in ["role","admin","is_admin","privilege","group"]):
                tasks.append(self._test_role_escalation(form))

        # Race condition on checkout/transfer-like endpoints
        for ep in endpoints:
            url = ep.get("url", "")
            if any(k in url.lower()
                   for k in ["checkout","purchase","transfer","pay","order","redeem"]):
                tasks.append(self._test_race_condition(url))

        # Forced browsing to privileged paths
        tasks.append(self._test_forced_browsing(target))

        # Mass assignment probe
        for form in forms[:5]:
            tasks.append(self._test_mass_assignment(form))

        for i in range(0, len(tasks), 4):
            await asyncio.gather(*tasks[i:i+4], return_exceptions=True)

    # ─── IDOR ──────────────────────────────────────────────────

    async def _test_idor(self, url: str):
        """Test Insecure Direct Object Reference by manipulating IDs."""
        # Numeric ID tampering
        num_match = re.search(r'/(\d+)(?:/|$|\?)', url)
        if num_match:
            original = int(num_match.group(1))
            candidates = [1, 2, original - 1, original + 1, 9999]

            original_resp = await self.get(url)
            if not original_resp or original_resp.status_code != 200:
                return

            for cid in candidates:
                if cid == original or cid < 1:
                    continue
                test_url = url[:num_match.start(1)] + str(cid) + url[num_match.end(1):]
                resp = await self.get(test_url)
                if (resp and resp.status_code == 200
                        and resp.text != original_resp.text
                        and len(resp.text) > 80):
                    await self.report_finding(Finding(
                        scan_id=self.task.scan_id,
                        agent_type=self.agent_type,
                        title=f"IDOR — Unauthorized Object Access",
                        description=(
                            f"Accessing ID {cid} instead of {original} at "
                            f"{urlparse(url).path} returned a different 200 response. "
                            "Horizontal privilege escalation is possible."
                        ),
                        severity=Severity.HIGH,
                        owasp_category=OWASPCategory.A01,
                        cvss_score=8.1,
                        url=test_url,
                        parameter="id",
                        evidence=Evidence(
                            request=f"GET {test_url}",
                            response=resp.text[:300],
                            payload=str(cid),
                        ),
                        remediation=(
                            "Validate that the authenticated user has permission "
                            "to access each specific object. Never rely on "
                            "obscurity of IDs — use server-side ownership checks."
                        )
                    ))
                    return

    # ─── Price Manipulation ─────────────────────────────────────

    async def _test_price_manipulation(self, form: Dict):
        """Tamper with price/amount/quantity fields."""
        url    = form.get("url", "")
        method = form.get("method", "POST")
        inputs = form.get("inputs", [])

        price_fields = [
            i for i in inputs
            if any(k in i.lower() for k in ["price","amount","cost","total"])
        ]
        qty_fields = [
            i for i in inputs
            if any(k in i.lower() for k in ["qty","quantity","count","num"])
        ]

        for field in price_fields:
            for payload in ["0", "-1", "0.001", "0.00"]:
                data = {i: "test" for i in inputs}
                data[field] = payload
                resp = await self._submit(url, method, data)
                if resp and resp.status_code in (200, 201, 302):
                    if not any(
                        err in resp.text.lower()
                        for err in ["invalid","error","minimum","must be"]
                    ):
                        await self.report_finding(Finding(
                            scan_id=self.task.scan_id,
                            agent_type=self.agent_type,
                            title=f"Price Manipulation — '{field}' Accepts {payload}",
                            description=(
                                f"The field '{field}' accepted the value '{payload}' "
                                f"without server-side validation. "
                                "This may allow purchasing items for free or negative amounts."
                            ),
                            severity=Severity.HIGH,
                            owasp_category=OWASPCategory.A04,
                            cvss_score=7.5,
                            url=url,
                            parameter=field,
                            evidence=Evidence(
                                request=f"{method} {url} [{field}={payload}]",
                                response=resp.text[:300],
                                payload=payload,
                            ),
                            remediation=(
                                "Always validate price/amount server-side. "
                                "Never trust client-submitted prices — "
                                "look up the canonical price from your database."
                            )
                        ))
                        return

        for field in qty_fields:
            for payload in ["-1", "0", "99999", "-9999"]:
                data = {i: "test" for i in inputs}
                data[field] = payload
                resp = await self._submit(url, method, data)
                if resp and resp.status_code in (200, 201, 302):
                    if not any(
                        err in resp.text.lower()
                        for err in ["invalid","error","minimum","must be positive"]
                    ):
                        await self.report_finding(Finding(
                            scan_id=self.task.scan_id,
                            agent_type=self.agent_type,
                            title=f"Quantity Manipulation — '{field}' Accepts {payload}",
                            description=(
                                f"Quantity field '{field}' accepts invalid value '{payload}'. "
                                "May allow negative quantity exploits or overflow."
                            ),
                            severity=Severity.MEDIUM,
                            owasp_category=OWASPCategory.A04,
                            cvss_score=5.4,
                            url=url,
                            parameter=field,
                            evidence=Evidence(
                                request=f"{method} {url} [{field}={payload}]",
                                response=resp.text[:300],
                                payload=payload,
                            ),
                            remediation="Validate quantity is a positive integer server-side."
                        ))
                        return

    # ─── Role Escalation ────────────────────────────────────────

    async def _test_role_escalation(self, form: Dict):
        """Try injecting admin role into form parameters."""
        url    = form.get("url", "")
        method = form.get("method", "POST")
        inputs = form.get("inputs", [])

        role_fields = [
            i for i in inputs
            if any(k in i.lower() for k in ["role","is_admin","admin","privilege"])
        ]

        for field in role_fields:
            for payload in ["admin", "1", "true", "superuser", "root"]:
                data = {i: "test" for i in inputs}
                data[field] = payload
                resp = await self._submit(url, method, data)
                if resp and resp.status_code in (200, 201, 302):
                    if any(
                        k in resp.text.lower()
                        for k in ["admin","dashboard","welcome","success","panel"]
                    ):
                        await self.report_finding(Finding(
                            scan_id=self.task.scan_id,
                            agent_type=self.agent_type,
                            title=f"Privilege Escalation via '{field}' Parameter",
                            description=(
                                f"Submitting '{payload}' in the '{field}' field "
                                "appears to grant elevated privileges. "
                                "Mass assignment or missing server-side validation."
                            ),
                            severity=Severity.CRITICAL,
                            owasp_category=OWASPCategory.A04,
                            cvss_score=9.8,
                            url=url,
                            parameter=field,
                            evidence=Evidence(
                                request=f"{method} {url} [{field}={payload}]",
                                response=resp.text[:300],
                                payload=payload,
                            ),
                            remediation=(
                                "Never allow client-submitted role or privilege fields. "
                                "Use allowlists for mass assignment. "
                                "Set roles exclusively server-side."
                            )
                        ))
                        return

    # ─── Race Condition ─────────────────────────────────────────

    async def _test_race_condition(self, url: str):
        """Send concurrent requests to detect race conditions."""
        CONCURRENT = 10

        async def single_request():
            return await self.get(url)

        # Fire N requests simultaneously
        results = await asyncio.gather(
            *[single_request() for _ in range(CONCURRENT)],
            return_exceptions=True
        )

        success_count = sum(
            1 for r in results
            if hasattr(r, "status_code") and r.status_code == 200
        )

        # If all succeed on an operation that should only work once → race condition
        if success_count >= CONCURRENT * 0.8:
            await self.report_finding(Finding(
                scan_id=self.task.scan_id,
                agent_type=self.agent_type,
                title=f"Potential Race Condition — {urlparse(url).path}",
                description=(
                    f"{success_count}/{CONCURRENT} concurrent requests to "
                    f"{url} all returned 200. If this endpoint performs "
                    "a one-time action (purchase, redeem, transfer), "
                    "a race condition may allow duplicate execution."
                ),
                severity=Severity.HIGH,
                owasp_category=OWASPCategory.A04,
                cvss_score=7.5,
                url=url,
                evidence=Evidence(
                    request=f"GET {url} ×{CONCURRENT} concurrent",
                    response=f"{success_count}/{CONCURRENT} returned 200",
                    payload=f"{CONCURRENT} simultaneous requests",
                ),
                remediation=(
                    "Use database-level locks, idempotency keys, or atomic "
                    "transactions to prevent duplicate processing of critical operations."
                )
            ))

    # ─── Forced Browsing ────────────────────────────────────────

    async def _test_forced_browsing(self, target: str):
        """Try to access admin/privileged paths directly."""
        privileged_paths = [
            "/admin", "/admin/", "/admin/users", "/admin/dashboard",
            "/manager", "/console", "/control", "/cp",
            "/superuser", "/staff", "/internal",
            "/admin/config", "/admin/settings",
            "/api/admin", "/api/internal",
        ]
        for path in privileged_paths:
            url  = urljoin(target, path)
            resp = await self.get(url)
            if (resp and resp.status_code == 200 and len(resp.text) > 200
                    and not any(
                        k in resp.text.lower()
                        for k in ["login","sign in","unauthorized","403","404"]
                    )):
                await self.report_finding(Finding(
                    scan_id=self.task.scan_id,
                    agent_type=self.agent_type,
                    title=f"Privileged Path Accessible: {path}",
                    description=(
                        f"The admin/privileged path {url} returned HTTP 200 "
                        "without requiring authentication or authorization."
                    ),
                    severity=Severity.CRITICAL,
                    owasp_category=OWASPCategory.A01,
                    cvss_score=9.1,
                    url=url,
                    evidence=Evidence(
                        request=f"GET {url}",
                        response=resp.text[:300],
                    ),
                    remediation=(
                        "Require authentication and authorization checks on all "
                        "admin/privileged paths. Implement role-based access control."
                    )
                ))

    # ─── Mass Assignment ────────────────────────────────────────

    async def _test_mass_assignment(self, form: Dict):
        """Inject extra fields not present in the form."""
        url    = form.get("url", "")
        method = form.get("method", "POST")
        inputs = form.get("inputs", [])

        extra_fields = {
            "is_admin":   "true",
            "role":       "admin",
            "verified":   "true",
            "active":     "true",
            "balance":    "99999",
            "credit":     "99999",
        }

        # Normal request
        normal_data = {i: "test" for i in inputs}
        normal_resp = await self._submit(url, method, normal_data)
        if not normal_resp:
            return

        # Request with extra admin fields
        inject_data = {**normal_data, **extra_fields}
        inject_resp = await self._submit(url, method, inject_data)

        if (inject_resp and
                inject_resp.status_code == normal_resp.status_code and
                inject_resp.text != normal_resp.text):
            await self.report_finding(Finding(
                scan_id=self.task.scan_id,
                agent_type=self.agent_type,
                title="Potential Mass Assignment Vulnerability",
                description=(
                    f"Injecting extra fields (is_admin, role, balance) into "
                    f"{url} produced a different response than the normal request. "
                    "The server may be processing unauthorized fields."
                ),
                severity=Severity.HIGH,
                owasp_category=OWASPCategory.A04,
                cvss_score=8.1,
                url=url,
                evidence=Evidence(
                    request=f"{method} {url} [+{list(extra_fields.keys())}]",
                    response=inject_resp.text[:300],
                    payload=str(extra_fields),
                ),
                remediation=(
                    "Use allowlists (DTOs/serializers) that explicitly define "
                    "which fields can be bound from user input. "
                    "Never bind all incoming fields directly to model objects."
                )
            ))

    # ─── Helpers ────────────────────────────────────────────────

    async def _submit(self, url: str, method: str, data: Dict):
        try:
            if method.upper() == "GET":
                from urllib.parse import urlencode
                sep = "&" if "?" in url else "?"
                return await self.get(f"{url}{sep}{urlencode(data)}")
            else:
                return await self.post(url, data=data)
        except Exception as e:
            logger.debug(f"Submit error: {e}")
            return None
