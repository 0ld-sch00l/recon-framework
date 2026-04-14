"""operator/tunnel_manager/providers/proxmox.py — Proxmox VM management"""
import asyncio
import httpx
import logging
import time
from typing import Dict, Optional

logger = logging.getLogger(__name__)


class ProxmoxProvider:

    def __init__(self, host: str, user: str, password: str,
                 node: str = "pve", template_id: int = 9000,
                 verify_ssl: bool = False):
        self.host        = host
        self.node        = node
        self.template_id = template_id
        self.verify_ssl  = verify_ssl
        self.base_url    = f"https://{host}:8006/api2/json"
        self._user       = user
        self._password   = password
        self._ticket     = None
        self._csrf       = None

    # ─── Auth ──────────────────────────────────────────────────

    async def authenticate(self):
        async with httpx.AsyncClient(verify=self.verify_ssl) as c:
            r = await c.post(f"{self.base_url}/access/ticket",
                             data={"username": self._user, "password": self._password})
            r.raise_for_status()
            d = r.json()["data"]
            self._ticket = d["ticket"]
            self._csrf   = d["CSRFPreventionToken"]
        logger.info("Proxmox authenticated")

    def _h(self) -> Dict:
        return {"CSRFPreventionToken": self._csrf,
                "Cookie": f"PVEAuthCookie={self._ticket}"}

    # ─── VM Lifecycle ──────────────────────────────────────────

    async def create_vm(self, name: str, region: str, size: str,
                        startup_script: str, agent_id: str = None) -> Dict:
        if not self._ticket:
            await self.authenticate()

        from config.settings import get_settings
        s = get_settings()
        vm_id    = s.agent_vm_ids.get(agent_id, 199)
        agent_ip = s.agent_ips.get(agent_id, "10.10.10.199")

        await self._delete_if_exists(vm_id)
        await self._clone(vm_id, name)
        await self._configure(vm_id, agent_ip, startup_script)
        await self._start(vm_id)
        await self._wait_reachable(agent_ip)

        logger.info(f"VM {vm_id} ({name}) @ {agent_ip} ready")
        return {"id": str(vm_id), "ip": agent_ip}

    async def destroy_vm(self, vm_id: str):
        if not self._ticket:
            await self.authenticate()
        vid = int(vm_id)
        try:
            await self._stop(vid)
            await asyncio.sleep(3)
        except Exception:
            pass
        async with httpx.AsyncClient(verify=self.verify_ssl) as c:
            await c.delete(f"{self.base_url}/nodes/{self.node}/qemu/{vid}",
                           headers=self._h(), timeout=30)
        logger.info(f"Destroyed VM {vm_id}")

    async def list_agent_vms(self) -> list:
        if not self._ticket:
            await self.authenticate()
        async with httpx.AsyncClient(verify=self.verify_ssl) as c:
            r = await c.get(f"{self.base_url}/nodes/{self.node}/qemu",
                            headers=self._h(), timeout=30)
        vms = r.json().get("data", [])
        return [v for v in vms if v.get("name", "").startswith("rf-")]

    # ─── Internal ──────────────────────────────────────────────

    async def _clone(self, new_id: int, name: str):
        async with httpx.AsyncClient(verify=self.verify_ssl) as c:
            r = await c.post(
                f"{self.base_url}/nodes/{self.node}/qemu/{self.template_id}/clone",
                headers=self._h(),
                data={"newid": new_id, "name": name, "full": 1, "storage": "local-lvm"},
                timeout=120)
            r.raise_for_status()
            await self._wait_task(r.json()["data"])
        logger.info(f"Cloned template {self.template_id} → {new_id}")

    async def _configure(self, vm_id: int, ip: str, startup_script: str):
        gw = ip.rsplit(".", 1)[0] + ".1"
        async with httpx.AsyncClient(verify=self.verify_ssl) as c:
            await c.put(
                f"{self.base_url}/nodes/{self.node}/qemu/{vm_id}/config",
                headers=self._h(),
                data={
                    "ipconfig1": f"ip={ip}/24,gw={gw}",
                    "ciuser":    "rfagent",
                    "cipassword": "Rf@g3nt2024!",
                    "searchdomain": "local",
                },
                timeout=30)
        logger.debug(f"Configured VM {vm_id} with IP {ip}")

    async def _start(self, vm_id: int):
        async with httpx.AsyncClient(verify=self.verify_ssl) as c:
            r = await c.post(
                f"{self.base_url}/nodes/{self.node}/qemu/{vm_id}/status/start",
                headers=self._h(), timeout=30)
            r.raise_for_status()
            await self._wait_task(r.json()["data"])

    async def _stop(self, vm_id: int):
        async with httpx.AsyncClient(verify=self.verify_ssl) as c:
            r = await c.post(
                f"{self.base_url}/nodes/{self.node}/qemu/{vm_id}/status/stop",
                headers=self._h(), timeout=30)
            r.raise_for_status()

    async def _delete_if_exists(self, vm_id: int):
        try:
            await self.destroy_vm(str(vm_id))
        except Exception:
            pass

    async def _wait_task(self, task_id: str, timeout: int = 120):
        start = time.time()
        while time.time() - start < timeout:
            async with httpx.AsyncClient(verify=self.verify_ssl) as c:
                r = await c.get(
                    f"{self.base_url}/nodes/{self.node}/tasks/{task_id}/status",
                    headers=self._h(), timeout=30)
            if r.json()["data"]["status"] == "stopped":
                return
            await asyncio.sleep(2)
        raise TimeoutError(f"Proxmox task {task_id} timed out")

    async def _wait_reachable(self, ip: str, timeout: int = 120):
        start = time.time()
        while time.time() - start < timeout:
            proc = await asyncio.create_subprocess_exec(
                "ping", "-c", "1", "-W", "1", ip,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL)
            await proc.wait()
            if proc.returncode == 0:
                await asyncio.sleep(8)   # let services start
                logger.info(f"VM at {ip} reachable")
                return
            await asyncio.sleep(3)
        raise TimeoutError(f"VM at {ip} never became reachable")
