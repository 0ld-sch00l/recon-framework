"""agents/auth/agent.py — Authentication testing"""
import asyncio, logging, re
from typing import List, Dict
from agents.base.agent import BaseAgent
from shared.models.scan import AgentType, Finding, Severity, OWASPCategory, Evidence

logger = logging.getLogger(__name__)

WEAK_CREDS = [("admin","admin"),("admin","password"),("admin","admin123"),
              ("admin",""),("root","root"),("test","test"),("guest","guest"),
              ("administrator","administrator"),("user","user")]

JWT_WEAK_SECRETS = ["secret","password","123456","changeme","jwt_secret","mysecret"]


class AuthAgent(BaseAgent):
    agent_type = AgentType.AUTH

    async def run(self):
        forms     = self.task.config.get("forms", [])
        endpoints = self.task.config.get("endpoints", [])
        target    = self.task.target

        login_forms = [f for f in forms if any(
            x in str(f.get("inputs","")).lower() for x in ["password","passwd","pwd"])]

        tasks = []
        for form in login_forms:
            tasks.append(self._test_login_form(form))

        # Check for JWT in common endpoints
        for ep in endpoints[:20]:
            tasks.append(self._test_jwt(ep["url"]))

        # Check security headers related to auth
        tasks.append(self._test_auth_headers(target))

        await asyncio.gather(*tasks, return_exceptions=True)

    async def _test_login_form(self, form: Dict):
        url    = form["url"]
        inputs = form.get("inputs", [])

        user_field = next((i for i in inputs if any(x in i.lower()
                           for x in ["user","email","login","name"])), None)
        pass_field = next((i for i in inputs if any(x in i.lower()
                           for x in ["pass","pwd","password"])), None)

        if not (user_field and pass_field):
            return

        # Test default credentials
        for user, pwd in WEAK_CREDS:
            resp = await self.post(url, data={user_field: user, pass_field: pwd})
            if not resp: continue
            if resp.status_code in (200, 302) and any(
                x in resp.text.lower() for x in ["dashboard","logout","welcome","profile"]
            ):
                await self.report_finding(Finding(
                    scan_id=self.task.scan_id, agent_type=self.agent_type,
                    title=f"Default Credentials Work: {user}/{pwd}",
                    description=f"Login succeeded with default credentials '{user}'/'{pwd}' at {url}",
                    severity=Severity.CRITICAL, owasp_category=OWASPCategory.A07,
                    cvss_score=9.8, url=url,
                    evidence=Evidence(request=f"POST {url} [{user_field}={user}]",
                                      response=resp.text[:300], payload=f"{user}:{pwd}"),
                    remediation="Remove default credentials. Enforce strong password policy."))
                return

        # Test username enumeration
        fake_user_resp = await self.post(url, data={user_field: "nonexistent_xyz_9999", pass_field: "wrongpass"})
        real_user_resp = await self.post(url, data={user_field: "admin", pass_field: "wrongpass"})

        if fake_user_resp and real_user_resp:
            if fake_user_resp.text != real_user_resp.text and len(fake_user_resp.text) != len(real_user_resp.text):
                await self.report_finding(Finding(
                    scan_id=self.task.scan_id, agent_type=self.agent_type,
                    title="Username Enumeration via Response Difference",
                    description="Different responses for valid vs invalid usernames allow user enumeration.",
                    severity=Severity.MEDIUM, owasp_category=OWASPCategory.A07,
                    cvss_score=5.3, url=url,
                    evidence=Evidence(
                        request=f"POST {url}",
                        response=f"Valid user response length: {len(real_user_resp.text)} vs invalid: {len(fake_user_resp.text)}"),
                    remediation="Return identical responses for valid and invalid usernames."))

        # Test brute force protection — 10 rapid requests
        blocked = False
        for i in range(10):
            r = await self.post(url, data={user_field: "admin", pass_field: f"wrong{i}"})
            if r and r.status_code in (429, 403):
                blocked = True; break

        if not blocked:
            await self.report_finding(Finding(
                scan_id=self.task.scan_id, agent_type=self.agent_type,
                title="No Brute Force Protection on Login",
                description="10 consecutive failed login attempts were not rate-limited or blocked.",
                severity=Severity.HIGH, owasp_category=OWASPCategory.A07,
                cvss_score=7.5, url=url,
                evidence=Evidence(request=f"POST {url} x10", response="No 429/403 response received"),
                remediation="Implement rate limiting, account lockout, or CAPTCHA after failed attempts."))

    async def _test_jwt(self, url: str):
        resp = await self.get(url)
        if not resp: return

        auth_header = resp.headers.get("authorization","")
        cookies     = resp.headers.get("set-cookie","")

        # Look for JWT patterns
        jwt_pattern = r'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+'
        for source in [auth_header, cookies, resp.text[:2000]]:
            match = re.search(jwt_pattern, source)
            if match:
                token = match.group(0)
                # Check for alg:none
                import base64, json
                try:
                    header_b64 = token.split(".")[0] + "=="
                    header     = json.loads(base64.b64decode(header_b64).decode())
                    if header.get("alg","").lower() == "none":
                        await self.report_finding(Finding(
                            scan_id=self.task.scan_id, agent_type=self.agent_type,
                            title="JWT Algorithm 'none' Accepted",
                            description="JWT using alg:none — signature validation is disabled.",
                            severity=Severity.CRITICAL, owasp_category=OWASPCategory.A02,
                            cvss_score=9.1, url=url,
                            evidence=Evidence(request=f"GET {url}", response=token[:100]),
                            remediation="Explicitly whitelist allowed JWT algorithms. Never accept 'none'."))
                except Exception:
                    pass

    async def _test_auth_headers(self, url: str):
        resp = await self.get(url)
        if not resp: return
        if not resp.headers.get("set-cookie",""):
            return
        cookie = resp.headers.get("set-cookie","")
        issues = []
        if "httponly" not in cookie.lower():
            issues.append(("Missing HttpOnly on Session Cookie",
                           "Session cookie accessible to JavaScript — XSS can steal it.",
                           "Add HttpOnly flag to all session cookies."))
        if "secure" not in cookie.lower():
            issues.append(("Missing Secure Flag on Session Cookie",
                           "Session cookie transmitted over HTTP — vulnerable to interception.",
                           "Add Secure flag. Use HTTPS only."))
        if "samesite" not in cookie.lower():
            issues.append(("Missing SameSite on Session Cookie",
                           "No SameSite flag — CSRF attacks may be possible.",
                           "Add SameSite=Strict or SameSite=Lax to session cookies."))

        for title, desc, rem in issues:
            await self.report_finding(Finding(
                scan_id=self.task.scan_id, agent_type=self.agent_type,
                title=title, description=desc, severity=Severity.MEDIUM,
                owasp_category=OWASPCategory.A07, cvss_score=4.3, url=url,
                evidence=Evidence(request=f"GET {url}", response=cookie[:200]),
                remediation=rem))
