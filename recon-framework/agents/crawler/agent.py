"""agents/crawler/agent.py — Spider & surface mapper"""
import asyncio, logging, re
from typing import Set, List, Dict
from urllib.parse import urljoin, urlparse
from agents.base.agent import BaseAgent
from shared.models.scan import AgentType, Finding, Severity, OWASPCategory, Evidence

logger = logging.getLogger(__name__)

class CrawlerAgent(BaseAgent):
    agent_type = AgentType.CRAWLER

    def __init__(self, *args, max_depth: int = 5, **kwargs):
        super().__init__(*args, **kwargs)
        self.max_depth = max_depth
        self.visited:   Set[str]  = set()
        self.endpoints: List[Dict] = []
        self.forms:     List[Dict] = []
        self.js_files:  List[str]  = []
        self.tech_stack: Dict      = {}

    async def run(self):
        target = self.task.target
        await self._fingerprint(target)
        await self._crawl(target, 0)
        await self._analyze_js()
        await self._check_sensitive(target)
        await self._check_headers(target)
        self.task.config["endpoints"]  = self.endpoints
        self.task.config["forms"]      = self.forms
        self.task.config["tech_stack"] = self.tech_stack
        logger.info(f"[Crawler] {len(self.endpoints)} endpoints, {len(self.forms)} forms")

    async def _crawl(self, url: str, depth: int):
        if depth > self.max_depth or url in self.visited or not self._in_scope(url):
            return
        self.visited.add(url)
        resp = await self.get(url)
        if not resp: return
        self.endpoints.append({"url": url, "status": resp.status_code,
                                "content_type": resp.headers.get("content-type",""), "depth": depth})
        content = resp.text
        self.forms.extend(self._extract_forms(content, url))
        self.js_files.extend(self._extract_js(content, url))
        links = self._extract_links(content, url)
        await asyncio.gather(*[self._crawl(l, depth+1) for l in links[:10]])

    async def _fingerprint(self, url: str):
        resp = await self.get(url)
        if not resp: return
        tech = {}
        h = resp.headers
        if "server"       in h: tech["server"]     = h["server"]
        if "x-powered-by" in h: tech["powered_by"] = h["x-powered-by"]
        body = resp.text
        patterns = {"wordpress": r"wp-content|wp-includes", "drupal": r"Drupal\.settings",
                    "laravel": r"laravel_session", "django": r"csrfmiddlewaretoken",
                    "react": r"__REACT_DEVTOOLS|react-root", "angular": r"ng-version",
                    "vue": r"__vue__", "nextjs": r"__NEXT_DATA__"}
        for name, pat in patterns.items():
            if re.search(pat, body, re.I):
                tech["framework"] = name; break
        self.tech_stack = tech
        logger.info(f"[Crawler] Tech: {tech}")

    async def _analyze_js(self):
        secret_patterns = {
            "AWS Key":     r"AKIA[0-9A-Z]{16}",
            "API Key":     r'api[_-]?key\s*[:=]\s*["\'][a-zA-Z0-9]{16,}["\']',
            "JWT Secret":  r'jwt[_-]?secret\s*[:=]\s*["\'][^"\']{8,}["\']',
            "Private Key": r"-----BEGIN (RSA |EC )?PRIVATE KEY-----",
        }
        ep_re = re.compile(r'["\'](/api/[a-zA-Z0-9/_\-]+)["\']')
        for js_url in self.js_files[:20]:
            resp = await self.get(js_url)
            if not resp: continue
            for stype, pat in secret_patterns.items():
                if re.search(pat, resp.text):
                    await self.report_finding(Finding(
                        scan_id=self.task.scan_id, agent_type=self.agent_type,
                        title=f"Hardcoded {stype} in JavaScript",
                        description=f"Potential {stype} found in {js_url}",
                        severity=Severity.HIGH, owasp_category=OWASPCategory.A02,
                        url=js_url,
                        evidence=Evidence(request=f"GET {js_url}", response="[secret pattern matched]"),
                        remediation="Remove secrets from client-side code. Use environment variables server-side."))
            for ep in ep_re.findall(resp.text):
                full = urljoin(self.task.target, ep)
                if full not in [e["url"] for e in self.endpoints]:
                    self.endpoints.append({"url": full, "source": "js_analysis", "depth": -1})

    async def _check_sensitive(self, base: str):
        paths = ["/.env","/.git/HEAD","/config.php","/wp-config.php","/robots.txt",
                 "/.htaccess","/backup.zip","/backup.sql","/phpinfo.php","/admin",
                 "/api/docs","/swagger.json","/openapi.json","/.well-known/security.txt"]
        for path in paths:
            url = urljoin(base, path)
            resp = await self.get(url)
            if resp and resp.status_code == 200:
                sev = Severity.HIGH if any(x in path for x in [".env",".git","config"]) else Severity.MEDIUM
                await self.report_finding(Finding(
                    scan_id=self.task.scan_id, agent_type=self.agent_type,
                    title=f"Sensitive File Exposed: {path}",
                    description=f"Publicly accessible at {url}",
                    severity=sev, owasp_category=OWASPCategory.A05, url=url,
                    evidence=Evidence(request=f"GET {url}", response=resp.text[:200]),
                    remediation=f"Restrict access to {path} via server config or remove it."))

    async def _check_headers(self, url: str):
        resp = await self.get(url)
        if not resp: return
        checks = {
            "strict-transport-security": ("Missing HSTS Header", "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'"),
            "content-security-policy":   ("Missing Content-Security-Policy", "Define a strict CSP to prevent XSS"),
            "x-frame-options":           ("Missing X-Frame-Options (Clickjacking)", "Add 'X-Frame-Options: DENY'"),
            "x-content-type-options":    ("Missing X-Content-Type-Options", "Add 'X-Content-Type-Options: nosniff'"),
        }
        for header, (title, rem) in checks.items():
            if header not in resp.headers:
                await self.report_finding(Finding(
                    scan_id=self.task.scan_id, agent_type=self.agent_type,
                    title=title, description=f"Security header '{header}' is missing.",
                    severity=Severity.LOW, owasp_category=OWASPCategory.A05, url=url,
                    evidence=Evidence(request=f"GET {url}", response=str(dict(resp.headers))[:300]),
                    remediation=rem))

    def _extract_links(self, html: str, base: str) -> List[str]:
        hrefs = re.findall(r'href=["\']([^"\']+)["\']', html)
        return list({urljoin(base, h) for h in hrefs
                     if self._in_scope(urljoin(base, h)) and urljoin(base, h) not in self.visited})

    def _extract_forms(self, html: str, page: str) -> List[Dict]:
        forms = []
        for m in re.finditer(r'<form[^>]*>(.*?)</form>', html, re.DOTALL | re.I):
            fh = m.group(0)
            action = re.search(r'action=["\']([^"\']*)["\']', fh)
            method = re.search(r'method=["\']([^"\']*)["\']', fh)
            inputs = re.findall(r'<input[^>]*name=["\']([^"\']*)["\']', fh)
            forms.append({
                "url":    urljoin(page, action.group(1) if action else page),
                "method": (method.group(1) if method else "GET").upper(),
                "inputs": inputs, "page": page})
        return forms

    def _extract_js(self, html: str, base: str) -> List[str]:
        return [urljoin(base, s) for s in re.findall(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', html)]

    def _in_scope(self, url: str) -> bool:
        try:
            p = urlparse(url); t = urlparse(self.task.target)
            return p.netloc == t.netloc and p.scheme in ("http","https")
        except: return False
