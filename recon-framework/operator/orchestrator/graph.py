"""operator/orchestrator/graph.py — LangGraph scan pipeline"""
import asyncio
import logging
from datetime import datetime
from typing import List, Dict, Any
from shared.models.scan import Scan, ScanStatus, AgentType, AgentTask, Finding
from operator.tunnel_manager.factory import get_tunnel_manager
from agents.crawler.agent import CrawlerAgent
from agents.injection.agent import InjectionAgent
from agents.auth.agent import AuthAgent
from agents.api_tester.agent import APITesterAgent
from agents.business_logic.agent import BusinessLogicAgent
from agents.synthesis.agent import SynthesisAgent

logger = logging.getLogger(__name__)

# Live broadcast callback (set by API layer)
_broadcast_fn = None

def set_broadcast(fn):
    global _broadcast_fn
    _broadcast_fn = fn

async def _broadcast(event: dict):
    if _broadcast_fn:
        await _broadcast_fn(event)


async def run_scan(scan: Scan) -> List[Finding]:
    manager = get_tunnel_manager()
    all_findings: List[Finding] = []
    start_time = datetime.utcnow()
    scan.mode = __import__('config.settings', fromlist=['get_settings']).get_settings().deployment_mode

    try:
        # Phase 1 — Provision
        scan.status = ScanStatus.PROVISIONING
        await _broadcast({"type": "phase", "phase": "provisioning", "scan_id": scan.id})
        logger.info(f"[{scan.id}] Provisioning for mode={scan.mode}")

        active = [a for a in scan.config.agents if a != AgentType.SYNTHESIS]
        sessions = await manager.provision_all(active)
        await _broadcast({"type": "phase", "phase": "running", "scan_id": scan.id,
                         "tunnels": {k: v.dict() for k, v in sessions.items()}})

        # Phase 2 — Crawl
        scan.status = ScanStatus.RUNNING
        logger.info(f"[{scan.id}] Crawling {scan.config.scope.target_url}")

        crawler_task = AgentTask(
            scan_id=scan.id, agent_type=AgentType.CRAWLER,
            target=scan.config.scope.target_url,
            config={"max_depth": scan.config.scope.max_depth,
                    "scope": scan.config.scope.dict()})

        crawler = CrawlerAgent(
            task=crawler_task,
            proxy_url=manager.get_proxy_url("crawler"),
            rate_limit=scan.config.rate_limit)

        async def on_finding(f: Finding):
            all_findings.append(f)
            await _broadcast({"type": "finding", "scan_id": scan.id, "finding": f.dict()})

        crawler.on_finding(on_finding)
        await crawler.start()

        # Phase 3 — Parallel agents
        logger.info(f"[{scan.id}] Running parallel agents")
        shared_cfg = {
            "endpoints":  crawler_task.config.get("endpoints", []),
            "forms":      crawler_task.config.get("forms", []),
            "tech_stack": crawler_task.config.get("tech_stack", {}),
        }

        parallel = []
        if AgentType.INJECTION in scan.config.agents:
            inj_task = AgentTask(scan_id=scan.id, agent_type=AgentType.INJECTION,
                                 target=scan.config.scope.target_url, config=shared_cfg)
            inj = InjectionAgent(task=inj_task,
                                 proxy_url=manager.get_proxy_url("injection"),
                                 rate_limit=scan.config.rate_limit)
            inj.on_finding(on_finding)
            parallel.append(inj.start())

        if AgentType.AUTH in scan.config.agents:
            auth_task = AgentTask(scan_id=scan.id, agent_type=AgentType.AUTH,
                                  target=scan.config.scope.target_url, config=shared_cfg)
            auth_agent = AuthAgent(task=auth_task,
                                   proxy_url=manager.get_proxy_url("auth"),
                                   rate_limit=scan.config.rate_limit)
            auth_agent.on_finding(on_finding)
            parallel.append(auth_agent.start())

        if AgentType.API_TESTER in scan.config.agents:
            api_task = AgentTask(scan_id=scan.id, agent_type=AgentType.API_TESTER,
                                 target=scan.config.scope.target_url, config=shared_cfg)
            api_agent = APITesterAgent(task=api_task,
                                       proxy_url=manager.get_proxy_url("api_tester"),
                                       rate_limit=scan.config.rate_limit)
            api_agent.on_finding(on_finding)
            parallel.append(api_agent.start())

        if AgentType.BUSINESS_LOGIC in scan.config.agents:
            biz_task = AgentTask(scan_id=scan.id, agent_type=AgentType.BUSINESS_LOGIC,
                                 target=scan.config.scope.target_url, config=shared_cfg)
            biz_agent = BusinessLogicAgent(task=biz_task,
                                           proxy_url=manager.get_proxy_url("business_logic"),
                                           rate_limit=scan.config.rate_limit)
            biz_agent.on_finding(on_finding)
            parallel.append(biz_agent.start())

        if parallel:
            results = await asyncio.gather(*parallel, return_exceptions=True)
            for r in results:
                if isinstance(r, list):
                    for f in r:
                        if f not in all_findings:
                            all_findings.append(f)

        # Phase 4 — Synthesis
        scan.status = ScanStatus.SYNTHESIZING
        await _broadcast({"type": "phase", "phase": "synthesizing", "scan_id": scan.id})
        logger.info(f"[{scan.id}] AI synthesis ({len(all_findings)} findings)")

        duration = int((datetime.utcnow() - start_time).total_seconds())
        # Pull instructions from scan config (set by CLI --instruction-file)
        instructions = getattr(scan.config, "instructions", "") or ""
        synthesis = SynthesisAgent(scan_id=scan.id, instructions=instructions)
        report = await synthesis.synthesize(
            all_findings=all_findings,
            scan_metadata={"target": scan.config.scope.target_url,
                           "duration": duration, "mode": scan.mode,
                           "instructions": instructions})

        await _broadcast({"type": "complete", "scan_id": scan.id,
                         "risk_score": report.risk_score,
                         "total": report.total_findings,
                         "chains": len(report.attack_chains)})
        scan.status = ScanStatus.COMPLETE
        return all_findings

    except Exception as e:
        logger.error(f"[{scan.id}] Scan failed: {e}", exc_info=True)
        scan.status = ScanStatus.FAILED
        scan.error = str(e)
        await _broadcast({"type": "error", "scan_id": scan.id, "error": str(e)})
        return all_findings

    finally:
        logger.info(f"[{scan.id}] Teardown")
        await _broadcast({"type": "phase", "phase": "teardown", "scan_id": scan.id})
        try:
            await manager.teardown_all()
        except Exception as e:
            logger.error(f"Teardown error: {e}")
