#!/bin/bash
# scripts/proxmox/setup_base_vm.sh
# Run INSIDE the base Ubuntu 22.04 VM before converting to template (VM ID 9000)
# This installs everything agents need: ligolo-agent, python, playwright

set -e
echo "[Base VM Setup] Starting..."

# ── System update ─────────────────────────────────────────────
apt-get update && apt-get upgrade -y

# ── Core dependencies ─────────────────────────────────────────
apt-get install -y \
    python3 python3-pip python3-venv \
    wget curl git nmap net-tools iproute2 \
    iptables openssh-server cloud-init \
    libnss3 libatk1.0-0 libatk-bridge2.0-0 \
    libcups2 libdrm2 libxkbcommon0 libxcomposite1 \
    libxdamage1 libxfixes3 libxrandr2 libgbm1 \
    libpango-1.0-0 libcairo2 libasound2

# ── Python packages ───────────────────────────────────────────
pip3 install --break-system-packages \
    httpx playwright anthropic celery redis pydantic

# ── Playwright chromium ───────────────────────────────────────
python3 -m playwright install chromium
python3 -m playwright install-deps

# ── Ligolo-ng agent ───────────────────────────────────────────
LIGOLO_VER="0.6.2"
wget -q "https://github.com/nicocha30/ligolo-ng/releases/download/v${LIGOLO_VER}/ligolo-ng_agent_${LIGOLO_VER}_linux_amd64.tar.gz" \
     -O /tmp/ligolo-agent.tar.gz
tar xzf /tmp/ligolo-agent.tar.gz -C /tmp/
mv /tmp/agent /usr/local/bin/ligolo-agent
chmod +x /usr/local/bin/ligolo-agent
rm /tmp/ligolo-agent.tar.gz

# ── rfagent user ──────────────────────────────────────────────
id rfagent 2>/dev/null || useradd -m -s /bin/bash rfagent
echo "rfagent ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers

# ── SSH config ────────────────────────────────────────────────
sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config
sed -i 's/PasswordAuthentication no/PasswordAuthentication yes/' /etc/ssh/sshd_config

# ── Enable IP forwarding by default ───────────────────────────
echo "net.ipv4.ip_forward=1" >> /etc/sysctl.conf

# ── Cloud-init template prep ──────────────────────────────────
echo "[Base VM] Cleaning for template..."
apt-get autoremove -y && apt-get clean
cloud-init clean --logs
truncate -s 0 /etc/machine-id
rm -f /var/lib/dbus/machine-id
ln -s /etc/machine-id /var/lib/dbus/machine-id

echo "[Base VM] Ready. Now in Proxmox:"
echo "  1. Shut down this VM"
echo "  2. Right-click → Convert to Template"
echo "  3. Note the VM ID (should be 9000)"
