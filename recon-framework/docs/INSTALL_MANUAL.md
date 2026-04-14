# Installation Manual

## 1. Prerequisites

### Proxmox Host
- Proxmox VE 7.x or 8.x
- At least 8 GB RAM (4 GB per agent VM × 5 = 20 GB recommended)
- SSD storage for fast VM cloning

### Operator VM (runs inside Proxmox)
- Ubuntu 22.04 LTS
- 4 GB RAM, 2 cores, 40 GB disk
- Two NICs: `eth0` (vmbr0, LAN) and `eth1` (vmbr1, agent network)
- Static IP on agent network: `10.10.10.10`
- Docker + Docker Compose installed

### Required externally
- Anthropic API key (Claude) — console.anthropic.com
- Cloud API keys if using cloud mode (DO/Vultr/Linode)
- HTB VPN `.ovpn` file if using HTB mode

---

## 2. Proxmox Network Setup

Run on the **Proxmox host** (not inside a VM):

```bash
bash scripts/proxmox/setup_proxmox_network.sh
```

This adds `vmbr1` (10.10.10.0/24) as an isolated bridge for agent VMs.

---

## 3. Create Agent VM Template

### Create base VM in Proxmox UI
1. Click **Create VM**, ID = `9000`, name = `agent-template`
2. OS: Ubuntu 22.04 Server ISO
3. Disk: 20 GB on `local-lvm`
4. CPU: 2 cores, RAM: 1024 MB
5. Network: Add TWO interfaces:
   - `net0`: VirtIO, bridge `vmbr0` (WAN/LAN)
   - `net1`: VirtIO, bridge `vmbr1` (agent network)

### Install Ubuntu and run setup
```bash
# Inside the VM after Ubuntu install
wget -q https://raw.githubusercontent.com/YOUR_ORG/recon-framework/main/scripts/proxmox/setup_base_vm.sh
bash setup_base_vm.sh
```

### Convert to template
1. In Proxmox UI: right-click VM 9000 → **Convert to Template**
2. Confirm: `✓ Template`

---

## 4. Setup Operator VM

The operator VM is where Docker runs. It should be on both `vmbr0` (LAN) and `vmbr1` (agent network):

```bash
# Static IP on agent network (add to /etc/netplan/...)
# eth1: 10.10.10.10/24
# No gateway on eth1 (isolated)

# Apply netplan
sudo netplan apply
ping 10.10.10.1  # should reach Proxmox host
```

---

## 5. Install Docker

```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER
newgrp docker
docker compose version   # verify v2
```

---

## 6. Clone & Bootstrap

```bash
git clone git@github.com:YOUR_ORG/recon-framework.git
cd recon-framework
chmod +x scripts/bootstrap.sh
./scripts/bootstrap.sh
```

The bootstrap script:
- Creates `.env` from template
- Generates secret key
- Generates Ligolo-ng TLS certificates
- Downloads Ligolo-ng proxy binary
- Builds Docker containers

---

## 7. Configure .env

```bash
nano .env
```

**Minimum required settings:**
```bash
DEPLOYMENT_MODE=htb           # cloud | htb | local

CLAUDE_API_KEY=sk-ant-...     # from console.anthropic.com

PROXMOX_HOST=192.168.0.100    # your Proxmox server IP
PROXMOX_USER=root@pam
PROXMOX_PASSWORD=your_pve_pass
PROXMOX_TEMPLATE_ID=9000

OPERATOR_IP=10.10.10.10       # this VM's IP on vmbr1

POSTGRES_PASSWORD=choose_strong
REDIS_PASSWORD=choose_strong
```

---

## 8. Open Firewall Ports

On the operator VM:

```bash
sudo ufw allow 11601/tcp   # Ligolo-ng reverse tunnel
sudo ufw allow 8000/tcp    # API (internal only)
sudo ufw allow 3000/tcp    # Dashboard (internal only)
sudo ufw reload
```

---

## 9. Start

```bash
docker compose up -d
docker compose ps          # all should show "running"
```

Verify:
```bash
curl http://localhost:8000/api/health
# → {"status":"ok","mode":"htb"}

# Open dashboard
http://localhost:3000
```

---

## 10. HTB Mode Extra Steps

```bash
# Install OpenVPN
sudo apt install openvpn -y

# Connect to HTB VPN (before each session)
sudo openvpn --config ~/lab.ovpn --daemon

# Verify
ip addr show tun0   # should show 10.10.14.x
curl http://localhost:8000/api/vpn/status
# → {"connected": true, "ip": "10.10.14.x"}
```

---

## 11. Verify Everything

```bash
# API health
curl http://localhost:8000/api/health

# Server status
curl http://localhost:8000/api/status

# Proxmox connection (create test VM)
curl http://localhost:8000/api/status | python3 -m json.tool

# Dashboard
http://localhost:3000   # open in browser
```

---

## Troubleshooting

### Proxmox VMs not booting
```bash
# Check Proxmox task logs in UI
# Or via API:
curl -k -d "username=root@pam&password=YOUR_PASS" \
  https://192.168.0.100:8006/api2/json/access/ticket
```

### tun0 not appearing (HTB)
```bash
sudo openvpn --config ~/lab.ovpn   # run foreground to see errors
# Common fix: check ovpn file has correct server address
```

### Agent VMs can't reach target
```bash
# Check IP forwarding is enabled
sysctl net.ipv4.ip_forward   # should be 1

# Check iptables rules
iptables -t nat -L POSTROUTING -n -v

# Check routing from operator
ip route show
```

### Dashboard shows "OFFLINE"
```bash
# Check API is running
docker compose logs api

# Check WebSocket port
curl http://localhost:8000/api/health
```

### Ligolo agents not connecting
```bash
# Check ligolo container
docker compose logs ligolo

# Check port 11601 is open
ss -tlnp | grep 11601

# Test from Proxmox VM
nc -zv 10.10.10.10 11601
```

---

*See [USER_MANUAL.md](USER_MANUAL.md) for scan usage instructions*
