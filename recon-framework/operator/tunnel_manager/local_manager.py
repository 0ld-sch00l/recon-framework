"""operator/tunnel_manager/local_manager.py — Local lab mode"""
import asyncio
import subprocess
import logging
from typing import Dict, Optional
from shared.models.scan import TunnelSession, AgentType
from .providers.proxmox import ProxmoxProvider
from config.settings import get_settings

logger = logging.getLogger(__name__)


class LocalTunnelManager:
    """
    Local lab mode:
    - Agent VMs on Proxmox (10.10.10.x)
    - Targets on LAN (192.168.0.x)
    - iptables NAT routes agent traffic through operator's eth0 (LAN)
    """

    def __init__(self):
        s = self._s = get_settings()
        self.proxmox = ProxmoxProvider(
            host=s.proxmox_host, user=s.proxmox_user,
            password=s.proxmox_password, node=s.proxmox_node,
            template_id=s.proxmox_template_id,
            verify_ssl=s.proxmox_verify_ssl)
        self.sessions: Dict[str, TunnelSession] = {}
        self._routing_set = False

    async def provision_all(self, agents: list) -> Dict[str, TunnelSession]:
        await self._enable_forwarding()
        await self._setup_routing()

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

    async def teardown_all(self):
        await self._cleanup_routing()
        tasks = [self.proxmox.destroy_vm(s.vm_id)
                 for s in self.sessions.values()]
        await asyncio.gather(*tasks, return_exceptions=True)
        self.sessions.clear()
        logger.info("Local teardown complete")

    def get_proxy_url(self, agent_id: str) -> Optional[str]:
        return None

    def get_session(self, agent_id: str) -> Optional[TunnelSession]:
        return self.sessions.get(agent_id)

    async def rotate_tunnel(self, agent_id: str) -> TunnelSession:
        if agent_id in self.sessions:
            await self.proxmox.destroy_vm(self.sessions[agent_id].vm_id)
        new = await self._provision_one(agent_id)
        self.sessions[agent_id] = new
        return new

    async def _provision_one(self, agent_id: str) -> TunnelSession:
        s = self._s
        agent_ip = s.agent_ips[agent_id]
        startup  = self._startup_script(agent_id, agent_ip)
        vm_info  = await self.proxmox.create_vm(
            name=f"rf-{agent_id}", region="local",
            size="local-lvm", startup_script=startup,
            agent_id=agent_id)
        return TunnelSession(
            agent_id=agent_id, provider="proxmox-local",
            region="local", vm_ip=agent_ip,
            vm_id=vm_info["id"], exit_ip=agent_ip)

    def _startup_script(self, agent_id: str, agent_ip: str) -> str:
        s = self._s
        return f"""#!/bin/bash
set -e
# Route local lab traffic through operator's LAN interface
ip route add {s.local_target_network} via {s.operator_ip} dev eth1

# Start Ligolo-ng agent
nohup /usr/local/bin/ligolo-agent \
    -connect {s.operator_ip}:{s.ligolo_proxy_port} \
    -ignore-cert >> /tmp/ligolo.log 2>&1 &

echo "[{agent_id}] Local routes configured, Ligolo agent started"
"""

    async def _enable_forwarding(self):
        subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=1"],
                       check=True, capture_output=True)
        logger.info("IP forwarding enabled")

    async def _setup_routing(self):
        s = self._s
        agent_net = s.agent_network
        lan_iface = s.local_lan_interface
        cmds = [
            ["iptables", "-t", "nat", "-A", "POSTROUTING",
             "-s", agent_net, "-o", lan_iface, "-j", "MASQUERADE"],
            ["iptables", "-A", "FORWARD",
             "-i", "vmbr1", "-o", lan_iface, "-j", "ACCEPT"],
            ["iptables", "-A", "FORWARD",
             "-i", lan_iface, "-o", "vmbr1",
             "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
        ]
        for cmd in cmds:
            subprocess.run(cmd, capture_output=True)
        self._routing_set = True
        logger.info(f"Local routing: {agent_net} → {lan_iface} → {s.local_target_network}")

    async def _cleanup_routing(self):
        if not self._routing_set:
            return
        s = self._s
        subprocess.run(["iptables", "-t", "nat", "-D", "POSTROUTING",
                        "-s", s.agent_network, "-o", s.local_lan_interface,
                        "-j", "MASQUERADE"], capture_output=True)
        logger.info("Local routing rules removed")
