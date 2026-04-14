"""
agents/synthesis/agent.py
AI-powered synthesis using LiteLLM (multi-provider).
Primary: OpenAI Enterprise (gpt-4o / o3)
Fallback: Anthropic Claude
"""
import asyncio
import logging
import json
from typing import List, Dict, Optional

import litellm
from litellm import acompletion

from shared.models.scan import (
    Finding, AttackChain, ScanReport, Severity
)
from config.settings import get_settings

logger = logging.getLogger(__name__)
litellm.set_verbose = False


class SynthesisAgent:
    """
    Uses LiteLLM to support any provider.
    Primary: OpenAI Enterprise. Fallback: Claude.
    """

    def __init__(self, scan_id: str, instructions: str = ""):
        self.scan_id      = scan_id
        self.instructions = instructions
        s = get_settings()
        self._primary_model    = s.synthesis_model
        self._poc_model        = s.poc_model
        self._primary_api_key  = s.llm_api_key
        self._primary_api_base = s.llm_api_base
        self._fallback_model   = s.fallback_model
        self._fallback_api_key = s.claude_api_key

    async def synthesize(self, all_findings: List[Finding], scan_metadata: Dict) -> ScanReport:
        logger.info(f"[Synthesis] {len(all_findings)} findings — model: {self._primary_model}")
        unique  = self._dedup(all_findings)
        chains  = await self._build_chains(unique)
        summary = await self._executive_summary(unique, chains, scan_metadata)
        risk    = self._risk_score(unique, chains)

        poc_tasks = [
            self._gen_poc(chain, unique)
            for chain in chains
            if chain.severity in (Severity.CRITICAL, Severity.HIGH)
        ]
        if poc_tasks:
            pocs = await asyncio.gather(*poc_tasks, return_exceptions=True)
            poc_idx = 0
            for chain in chains:
                if chain.severity in (Severity.CRITICAL, Severity.HIGH):
                    result = pocs[poc_idx]
                    chain.poc_code = result if isinstance(result, str) else "# PoC failed"
                    poc_idx += 1

        return ScanReport(
            scan_id=self.scan_id,
            target=scan_metadata.get("target", ""),
            mode=scan_metadata.get("mode", "unknown"),
            duration_seconds=scan_metadata.get("duration", 0),
            total_findings=len(unique),
            findings_by_severity=self._count_sev(unique),
            findings=unique,
            attack_chains=chains,
            owasp_coverage=self._owasp_coverage(unique),
            executive_summary=summary,
            risk_score=risk,
        )

    async def _call(self, prompt: str, max_tokens: int = 2000, model_override: Optional[str] = None) -> str:
        candidates = []
        if self._primary_api_key:
            candidates.append({
                "model":    model_override or self._primary_model,
                "api_key":  self._primary_api_key,
                "api_base": self._primary_api_base,
            })
        if self._fallback_api_key and self._fallback_model:
            candidates.append({
                "model":    self._fallback_model,
                "api_key":  self._fallback_api_key,
                "api_base": None,
            })
        if not candidates:
            raise RuntimeError("No LLM API keys configured. Set LLM_API_KEY or CLAUDE_API_KEY in .env")

        last_error = None
        for c in candidates:
            try:
                kwargs = {
                    "model":      c["model"],
                    "messages":   [{"role": "user", "content": prompt}],
                    "max_tokens": max_tokens,
                    "api_key":    c["api_key"],
                }
                if c.get("api_base"):
                    kwargs["api_base"] = c["api_base"]
                response = await acompletion(**kwargs)
                text = response.choices[0].message.content.strip()
                if c["model"] != (model_override or self._primary_model):
                    logger.warning(f"[Synthesis] Used fallback: {c['model']}")
                return text
            except Exception as e:
                last_error = e
                logger.warning(f"[Synthesis] {c['model']} failed: {e}. Trying fallback...")
        raise RuntimeError(f"All LLM providers failed. Last: {last_error}")

    async def _build_chains(self, findings: List[Finding]) -> List[AttackChain]:
        if not findings:
            return []
        ctx = f"\n\nEngagement context:\n{self.instructions}" if self.instructions else ""
        data = json.dumps([{
            "id": f.id, "title": f.title, "severity": f.severity,
            "url": f.url, "parameter": f.parameter, "owasp": f.owasp_category,
            "description": f.description[:200],
        } for f in findings], indent=2)

        prompt = f"""You are an expert penetration tester analyzing security findings.{ctx}

Findings:
{data}

Identify findings that can be CHAINED into multi-step attack paths.
Only chain findings that are realistically exploitable together.

Return ONLY a JSON array. Each item:
- title, description, severity ("critical"|"high"|"medium"|"low")
- finding_ids (array), steps (array), impact (string), cvss_score (number)

No markdown fences. No preamble. JSON array only."""

        try:
            raw = await self._call(prompt, max_tokens=2000)
            raw = raw.replace("```json","").replace("```","").strip()
            return [AttackChain(
                scan_id=self.scan_id,
                title=c["title"], description=c["description"],
                severity=Severity(c["severity"]),
                findings=c.get("finding_ids",[]),
                steps=c.get("steps",[]),
                impact=c.get("impact",""),
                cvss_score=c.get("cvss_score"),
            ) for c in json.loads(raw)]
        except Exception as e:
            logger.error(f"[Synthesis] Chain building failed: {e}")
            return []

    async def _gen_poc(self, chain: AttackChain, findings: List[Finding]) -> str:
        cf = [f for f in findings if f.id in chain.findings]
        prompt = f"""Write a Python proof-of-concept for this attack chain.

Title: {chain.title}
Steps: {json.dumps(chain.steps)}
Findings: {json.dumps([{{"title": f.title, "url": f.url, "parameter": f.parameter}} for f in cf])}

Use requests library. Add comments. Include main(). Print success at each step.
Start with: # For authorized testing only
Return ONLY the Python code, no markdown."""
        try:
            return await self._call(prompt, max_tokens=1500, model_override=self._poc_model)
        except Exception as e:
            logger.error(f"[Synthesis] PoC failed: {e}")
            return "# PoC generation failed"

    async def _executive_summary(self, findings, chains, meta) -> str:
        sev = self._count_sev(findings)
        owasp = sorted(self._owasp_coverage(findings).items(), key=lambda x: x[1], reverse=True)[:3]
        ctx = f"\n\nEngagement context:\n{self.instructions}" if self.instructions else ""

        prompt = f"""Write a 3-paragraph executive summary for a penetration test report.{ctx}

Target: {meta.get('target','Web Application')}
Mode: {meta.get('mode','unknown').upper()}
Duration: {meta.get('duration',0)//60} minutes
Findings: {len(findings)} total — {json.dumps(sev)}
Attack chains: {len(chains)}
Top OWASP: {[o[0] for o in owasp]}

P1: Overall security posture. P2: Critical risks + business impact. P3: Top 3 remediation priorities.
C-suite audience. Professional tone. Return ONLY the text, no headings."""
        try:
            return await self._call(prompt, max_tokens=700)
        except Exception as e:
            logger.error(f"[Synthesis] Summary failed: {e}")
            return "Executive summary generation failed."

    def _dedup(self, findings):
        seen, out = set(), []
        for f in findings:
            k = (f.title, f.url, f.parameter)
            if k not in seen:
                seen.add(k); out.append(f)
        return out

    def _risk_score(self, findings, chains) -> float:
        if not findings: return 0.0
        w = {Severity.CRITICAL:10, Severity.HIGH:7, Severity.MEDIUM:4, Severity.LOW:1.5, Severity.INFO:0.5}
        base  = sum(w.get(f.severity,0) for f in findings)
        bonus = len([c for c in chains if c.severity == Severity.CRITICAL]) * 1.5
        return round(min(10.0, base / len(findings) + bonus), 1)

    def _count_sev(self, findings) -> Dict:
        out = {s.value: 0 for s in Severity}
        for f in findings: out[f.severity.value] += 1
        return out

    def _owasp_coverage(self, findings) -> Dict:
        out: Dict = {}
        for f in findings:
            if f.owasp_category:
                out[f.owasp_category.value] = out.get(f.owasp_category.value, 0) + 1
        return out
