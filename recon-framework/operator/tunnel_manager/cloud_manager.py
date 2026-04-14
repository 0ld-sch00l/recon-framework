"""operator/tunnel_manager/cloud_manager.py — Cloud mode (DO/Vultr/Linode)"""
import asyncio
import logging
from typing import Dict, Optional
from shared.models.scan import TunnelSession, AgentType, TunnelProvider
from config.settings import get_settings

logger = logging.getLogger(__name__)

# Provider → agent assignment for cloud mode
CLOUD_AGENT_MAP = {
    "crawler":        ("digitalocean", "nyc3"),
    "injection":      ("vultr",        "ams"),
    "auth":           ("linode",       "us-east"),
    "api_tester":     ("digitalocean", "lon1"),
    "business_logic": ("vultr",        "sgp"),
}


class CloudTunnelManager:
    """
    Production cloud mode: agents on ephemeral DO/Vultr/Linode VMs.
    Each agent gets a real public IP, Ligolo-ng reverse tunnel back.
    """

    def __init__(self):
        s = self._s = get_settings()
        self.sessions: Dict[str, TunnelSession] = {}
        self.providers = self._init_providers(s)

    def _init_providers(self, s) -> dict:
        providers = {}
        if s.do_api_key:
            from .providers.digitalocean import DigitalOceanProvider
            providers["digitalocean"] = DigitalOceanProvider(s.do_api_key)
        if s.vultr_api_key:
            from .providers.vultr import VultrProvider
            providers["vultr"] = VultrProvider(s.vultr_api_key)
        if s.linode_api_key:
            from .providers.linode import LinodeProvider
            providers["linode"] = LinodeProvider(s.linode_api_key)
        if not providers:
            raise RuntimeError(
                "Cloud mode requires at least one provider API key "
                "(DO_API_KEY, VULTR_API_KEY, or LINODE_API_KEY)")
        return providers

    async def provision_all(self, agents: list) -> Dict[str, TunnelSession]:
        tasks = [self._provision_one(a.value)
                 for a in agents if a != AgentType.SYNTHESIS]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        sessions = {}
        for agent, result in zip(
            [a for a in agents if a != AgentType.SYNTHESIS], results
        ):
            if isinstance(result, Exception):
                logger.error(f"Failed {agent}: {result}")
            else:
                sessions[agent.value] = result
                self.sessions[agent.value] = result
        return sessions

    async def _provision_one(self, agent_id: str) -> TunnelSession:
        s = self._s
        provider_name, region = CLOUD_AGENT_MAP.get(agent_id, ("digitalocean", "nyc3"))
        provider = self.providers.get(provider_name)
        if not provider:
            # fallback to any available provider
            provider_name, provider = next(iter(self.providers.items()))

        startup = self._startup_script(agent_id)
        vm_info = await provider.create_vm(
            name=f"rf-{agent_id}", region=region,
            size=provider.DEFAULT_SIZE, startup_script=startup)

        return TunnelSession(
            agent_id=agent_id, provider=provider_name,
            region=region, vm_ip=vm_info["ip"],
            vm_id=vm_info["id"], exit_ip=vm_info["ip"])

    def _startup_script(self, agent_id: str) -> str:
        s = self._s
        return f"""#!/bin/bash
apt-get update -qq
apt-get install -y wget
wget -q https://github.com/nicocha30/ligolo-ng/releases/download/v0.6.2/ligolo-ng_agent_0.6.2_linux_amd64.tar.gz
tar xzf ligolo-ng_agent_*.tar.gz
chmod +x agent
nohup ./agent -connect {s.operator_ip}:{s.ligolo_proxy_port} -ignore-cert >> /tmp/ligolo.log 2>&1 &
echo "[{agent_id}] Cloud agent started"
"""

    async def teardown_all(self):
        for agent_id, session in list(self.sessions.items()):
            try:
                provider_name = session.provider
                provider = self.providers.get(provider_name)
                if provider:
                    await provider.destroy_vm(session.vm_id)
                    logger.info(f"Destroyed cloud VM for {agent_id}")
            except Exception as e:
                logger.error(f"Error destroying {agent_id}: {e}")
        self.sessions.clear()

    def get_proxy_url(self, agent_id: str) -> Optional[str]:
        return f"socks5h://127.0.0.1:{1080 + list(self.sessions.keys()).index(agent_id) if agent_id in self.sessions else 1080}"

    def get_session(self, agent_id: str) -> Optional[TunnelSession]:
        return self.sessions.get(agent_id)
