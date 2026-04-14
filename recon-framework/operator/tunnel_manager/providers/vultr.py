"""operator/tunnel_manager/providers/vultr.py"""
import asyncio, httpx, logging
from typing import Dict

logger = logging.getLogger(__name__)

class VultrProvider:
    BASE_URL      = "https://api.vultr.com/v2"
    DEFAULT_SIZE  = "vc2-1c-1gb"
    DEFAULT_IMAGE = "387"  # Ubuntu 22.04

    def __init__(self, api_key: str):
        self.headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}

    async def create_vm(self, name: str, region: str, size: str, startup_script: str) -> Dict:
        async with httpx.AsyncClient() as c:
            r = await c.post(f"{self.BASE_URL}/instances", headers=self.headers, timeout=30,
                json={"region": region, "plan": size or self.DEFAULT_SIZE,
                      "os_id": int(self.DEFAULT_IMAGE), "label": name,
                      "user_data": startup_script, "tags": ["recon-framework"]})
            r.raise_for_status()
            instance_id = r.json()["instance"]["id"]
        ip = await self._wait_active(instance_id)
        return {"id": instance_id, "ip": ip}

    async def destroy_vm(self, vm_id: str):
        async with httpx.AsyncClient() as c:
            await c.delete(f"{self.BASE_URL}/instances/{vm_id}", headers=self.headers, timeout=30)
        logger.info(f"Destroyed Vultr instance {vm_id}")

    async def _wait_active(self, instance_id: str, timeout: int = 180) -> str:
        import time; start = time.time()
        while time.time() - start < timeout:
            async with httpx.AsyncClient() as c:
                r = await c.get(f"{self.BASE_URL}/instances/{instance_id}", headers=self.headers, timeout=30)
                inst = r.json()["instance"]
            if inst["status"] == "active" and inst.get("main_ip"):
                return inst["main_ip"]
            await asyncio.sleep(5)
        raise TimeoutError(f"Vultr {instance_id} timed out")
