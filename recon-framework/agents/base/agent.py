"""agents/base/agent.py — Base agent class"""
import asyncio, logging, random
from abc import ABC, abstractmethod
from typing import List, Optional, Dict
import httpx
from shared.models.scan import Finding, AgentTask, AgentStatus, AgentType

logger = logging.getLogger(__name__)

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 Version/17.2 Safari/605.1.15",
]

class BaseAgent(ABC):
    agent_type: AgentType = None

    def __init__(self, task: AgentTask, proxy_url: Optional[str] = None, rate_limit: int = 50):
        self.task        = task
        self.proxy_url   = proxy_url
        self.rate_limit  = rate_limit
        self.findings:   List[Finding] = []
        self._req_count  = 0
        self._blocked    = 0
        self.client:     Optional[httpx.AsyncClient] = None
        self._on_finding = None
        self._on_rotate  = None

    async def start(self) -> List[Finding]:
        self.task.status = AgentStatus.RUNNING
        logger.info(f"[{self.agent_type}] Starting → {self.task.target}")
        async with self._build_client() as client:
            self.client = client
            try:
                await self.run()
            except Exception as e:
                logger.error(f"[{self.agent_type}] Error: {e}", exc_info=True)
                self.task.status = AgentStatus.FAILED
            else:
                self.task.status = AgentStatus.COMPLETE
            self.task.findings_count = len(self.findings)
        logger.info(f"[{self.agent_type}] Done — {len(self.findings)} findings")
        return self.findings

    @abstractmethod
    async def run(self): ...

    def _build_client(self) -> httpx.AsyncClient:
        proxies = None
        if self.proxy_url:
            proxies = {"http://": self.proxy_url, "https://": self.proxy_url}
        return httpx.AsyncClient(
            proxies=proxies, headers=self._headers(),
            timeout=httpx.Timeout(30.0), follow_redirects=True, verify=False)

    def _headers(self) -> Dict:
        return {
            "User-Agent":      random.choice(USER_AGENTS),
            "Accept":          "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate",
        }

    async def get(self, url: str, **kw):  return await self._req("GET",  url, **kw)
    async def post(self, url: str, **kw): return await self._req("POST", url, **kw)

    async def _req(self, method: str, url: str, **kw):
        await self._throttle()
        try:
            r = await self.client.request(method, url, **kw)
            self._req_count += 1
            if r.status_code in (429, 403):
                self._blocked += 1
                if self._blocked >= 3 and self._on_rotate:
                    await self._on_rotate(self.agent_type)
                    self._blocked = 0
            return r
        except Exception as e:
            logger.debug(f"[{self.agent_type}] req error {url}: {e}")
            return None

    async def _throttle(self):
        if self._req_count > 0 and self._req_count % self.rate_limit == 0:
            await asyncio.sleep(1.0)

    async def report_finding(self, f: Finding):
        f.scan_id    = self.task.scan_id
        f.agent_type = self.agent_type
        self.findings.append(f)
        logger.info(f"[{self.agent_type}] [{f.severity.upper()}] {f.title}")
        if self._on_finding:
            await self._on_finding(f)

    def on_finding(self, cb):   self._on_finding = cb; return self
    def on_rotate_needed(self, cb): self._on_rotate = cb; return self
