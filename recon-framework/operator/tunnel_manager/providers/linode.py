"""operator/tunnel_manager/providers/linode.py"""
import asyncio, httpx, logging, secrets, string
from typing import Dict

logger = logging.getLogger(__name__)

class LinodeProvider:
    BASE_URL      = "https://api.linode.com/v4"
    DEFAULT_SIZE  = "g6-nanode-1"
    DEFAULT_IMAGE = "linode/ubuntu22.04"

    def __init__(self, api_key: str):
        self.headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}

    async def create_vm(self, name: str, region: str, size: str, startup_script: str) -> Dict:
        async with httpx.AsyncClient() as c:
            r = await c.post(f"{self.BASE_URL}/linode/instances", headers=self.headers, timeout=30,
                json={"type": size or self.DEFAULT_SIZE, "region": region,
                      "image": self.DEFAULT_IMAGE, "label": name[:32],
                      "user_data": startup_script, "tags": ["recon-framework"],
                      "root_pass": self._randpass(), "booted": True})
            r.raise_for_status()
            instance_id = r.json()["id"]
        ip = await self._wait_active(instance_id)
        return {"id": str(instance_id), "ip": ip}

    async def destroy_vm(self, vm_id: str):
        async with httpx.AsyncClient() as c:
            await c.delete(f"{self.BASE_URL}/linode/instances/{vm_id}", headers=self.headers, timeout=30)
        logger.info(f"Destroyed Linode {vm_id}")

    async def _wait_active(self, instance_id: int, timeout: int = 180) -> str:
        import time; start = time.time()
        while time.time() - start < timeout:
            async with httpx.AsyncClient() as c:
                r = await c.get(f"{self.BASE_URL}/linode/instances/{instance_id}", headers=self.headers, timeout=30)
                inst = r.json()
            if inst["status"] == "running" and inst.get("ipv4"):
                return inst["ipv4"][0]
            await asyncio.sleep(5)
        raise TimeoutError(f"Linode {instance_id} timed out")

    def _randpass(self) -> str:
        alpha = string.ascii_letters + string.digits + "!@#$%"
        return "".join(secrets.choice(alpha) for _ in range(24))
