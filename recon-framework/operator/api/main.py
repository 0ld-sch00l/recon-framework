"""operator/api/main.py — FastAPI app"""
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, BackgroundTasks, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import logging, json, asyncio
from datetime import datetime
from typing import List

from config.settings import get_settings
from shared.models.scan import Scan, ScanConfig, ScanStatus, Finding, AgentType
from operator.orchestrator import graph as orchestrator

logger = logging.getLogger(__name__)
settings = get_settings()

# ─── In-memory store (replace with DB in production) ────────────
scans_db:    dict = {}
findings_db: dict = {}
reports_db:  dict = {}
tunnels_db:  dict = {}

# ─── WebSocket manager ──────────────────────────────────────────
class WSManager:
    def __init__(self):
        self.connections: List[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.connections.append(ws)

    def disconnect(self, ws: WebSocket):
        if ws in self.connections:
            self.connections.remove(ws)

    async def broadcast(self, data: dict):
        dead = []
        for ws in self.connections:
            try:
                await ws.send_text(json.dumps(data, default=str))
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)

ws_manager = WSManager()
orchestrator.set_broadcast(ws_manager.broadcast)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(f"Recon Framework starting — mode: {settings.deployment_mode.upper()}")
    yield
    logger.info("Shutdown")

app = FastAPI(title="Recon Framework", version="1.0.0", lifespan=lifespan,
              docs_url="/api/docs", redoc_url=None)

app.add_middleware(CORSMiddleware,
    allow_origins=["*"], allow_credentials=True,
    allow_methods=["*"], allow_headers=["*"])


# ─── WebSocket ──────────────────────────────────────────────────
@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws_manager.connect(ws)
    # Send current state immediately on connect
    await ws.send_text(json.dumps({
        "type": "init",
        "mode": settings.deployment_mode,
        "scans": [_scan_summary(s) for s in scans_db.values()]
    }, default=str))
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(ws)


# ─── Health & Status ────────────────────────────────────────────
@app.get("/api/health")
async def health():
    return {"status": "ok", "version": "1.0.0",
            "mode": settings.deployment_mode,
            "operator_ip": settings.operator_ip}

@app.get("/api/status")
async def status():
    return {
        "mode":          settings.deployment_mode,
        "operator_ip":   settings.operator_ip,
        "agent_network": settings.agent_network,
        "proxmox_host":  settings.proxmox_host if settings.deployment_mode != "cloud" else None,
        "htb_vpn":       settings.htb_vpn_interface if settings.deployment_mode == "htb" else None,
        "active_scans":  len([s for s in scans_db.values() if s.status in
                              (ScanStatus.RUNNING, ScanStatus.PROVISIONING, ScanStatus.SYNTHESIZING)]),
        "total_scans":   len(scans_db),
        "total_findings": sum(len(v) for v in findings_db.values()),
    }


# ─── Scans ──────────────────────────────────────────────────────
@app.post("/api/scans")
async def create_scan(config: ScanConfig, background_tasks: BackgroundTasks):
    scan = Scan(config=config, mode=settings.deployment_mode)
    scans_db[scan.id] = scan
    findings_db[scan.id] = []
    background_tasks.add_task(_run_scan, scan)
    await ws_manager.broadcast({"type": "scan_created", "scan": _scan_summary(scan)})
    return {"scan_id": scan.id, "status": scan.status, "mode": scan.mode}

@app.get("/api/scans")
async def list_scans():
    return [_scan_summary(s) for s in reversed(list(scans_db.values()))]

@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str):
    scan = scans_db.get(scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return {**_scan_summary(scan),
            "config": scan.config.dict(),
            "error": scan.error}

@app.get("/api/scans/{scan_id}/findings")
async def get_findings(scan_id: str, severity: str = None):
    if scan_id not in scans_db:
        raise HTTPException(404, "Scan not found")
    findings = findings_db.get(scan_id, [])
    if severity:
        findings = [f for f in findings if f.severity == severity]
    return [f.dict() for f in findings]

@app.post("/api/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: str):
    scan = scans_db.get(scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    scan.status = ScanStatus.CANCELLED
    await ws_manager.broadcast({"type": "scan_cancelled", "scan_id": scan_id})
    return {"status": "cancelled"}

@app.delete("/api/scans/{scan_id}")
async def delete_scan(scan_id: str):
    scans_db.pop(scan_id, None)
    findings_db.pop(scan_id, None)
    return {"deleted": True}


# ─── Tunnels ────────────────────────────────────────────────────
@app.get("/api/tunnels")
async def get_tunnels():
    return tunnels_db

@app.post("/api/tunnels/teardown")
async def emergency_teardown():
    """Emergency: destroy all VMs immediately."""
    from operator.tunnel_manager.factory import get_tunnel_manager
    manager = get_tunnel_manager()
    await manager.teardown_all()
    tunnels_db.clear()
    await ws_manager.broadcast({"type": "teardown_complete"})
    return {"status": "all vms destroyed"}


# ─── VPN Status (HTB mode) ───────────────────────────────────────
@app.get("/api/vpn/status")
async def vpn_status():
    import subprocess
    iface = settings.htb_vpn_interface
    result = subprocess.run(["ip", "addr", "show", iface],
                            capture_output=True, text=True)
    connected = result.returncode == 0 and "inet " in result.stdout
    ip = None
    if connected:
        import re
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", result.stdout)
        if m:
            ip = m.group(1)
    return {"interface": iface, "connected": connected, "ip": ip}


# ─── Reports ────────────────────────────────────────────────────
@app.get("/api/reports/{scan_id}")
async def get_report(scan_id: str):
    report = reports_db.get(scan_id)
    if not report:
        raise HTTPException(404, "Report not found (scan may still be running)")
    return report


# ─── Helpers ────────────────────────────────────────────────────
def _scan_summary(scan: Scan) -> dict:
    return {
        "id":            scan.id,
        "target":        scan.config.scope.target_url,
        "status":        scan.status,
        "mode":          scan.mode,
        "created_at":    scan.created_at.isoformat() if scan.created_at else None,
        "started_at":    scan.started_at.isoformat() if scan.started_at else None,
        "completed_at":  scan.completed_at.isoformat() if scan.completed_at else None,
        "findings_count": len(findings_db.get(scan.id, [])),
        "agents":        [a.value for a in scan.config.agents],
        "error":         scan.error,
    }

async def _run_scan(scan: Scan):
    scan.started_at = datetime.utcnow()
    try:
        findings = await orchestrator.run_scan(scan)
        findings_db[scan.id] = findings
        scan.completed_at = datetime.utcnow()
    except Exception as e:
        logger.error(f"Scan {scan.id} error: {e}")
        scan.status = ScanStatus.FAILED
        scan.error = str(e)
    finally:
        await ws_manager.broadcast({"type": "scan_updated",
                                    "scan": _scan_summary(scan)})
