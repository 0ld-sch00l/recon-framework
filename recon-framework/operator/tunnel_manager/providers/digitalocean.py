"""operator/tunnel_manager/providers/digitalocean.py"""
import asyncio, httpx, logging
from typing import Dict

logger = logging.getLogger(__name__)

class DigitalOceanProvider:
    BASE_URL      = "https://api.digitalocean.com/v2"
    DEFAULT_SIZE  = "s-1vcpu-1gb"
    DEFAULT_IMAGE = "ubuntu-22-04-x64"

    def __init__(self, api_key: str):
        self.headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}

    async def create_vm(self, name: str, region: str, size: str, startup_script: str) -> Dict:
        async with httpx.AsyncClient() as c:
            r = await c.post(f"{self.BASE_URL}/droplets", headers=self.headers, timeout=30,
                json={"name": name, "region": region, "size": size or self.DEFAULT_SIZE,
                      "image": self.DEFAULT_IMAGE, "user_data": startup_script,
                      "tags": ["recon-framework"]})
            r.raise_for_status()
            droplet_id = r.json()["droplet"]["id"]
        ip = await self._wait_active(droplet_id)
        return {"id": str(droplet_id), "ip": ip}

    async def destroy_vm(self, vm_id: str):
        async with httpx.AsyncClient() as c:
            await c.delete(f"{self.BASE_URL}/droplets/{vm_id}", headers=self.headers, timeout=30)
        logger.info(f"Destroyed DO droplet {vm_id}")

    async def _wait_active(self, droplet_id: int, timeout: int = 120) -> str:
        import time; start = time.time()
        while time.time() - start < timeout:
            async with httpx.AsyncClient() as c:
                r = await c.get(f"{self.BASE_URL}/droplets/{droplet_id}", headers=self.headers, timeout=30)
                d = r.json()["droplet"]
            if d["status"] == "active":
                for net in d.get("networks",{}).get("v4",[]):
                    if net["type"] == "public": return net["ip_address"]
            await asyncio.sleep(5)
        raise TimeoutError(f"Droplet {droplet_id} timed out")
