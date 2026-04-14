#!/bin/bash
# scripts/proxmox/setup_proxmox_network.sh
# Run on the PROXMOX HOST to configure bridges
# vmbr0 = WAN/LAN (existing)
# vmbr1 = Agent isolated network (10.10.10.0/24)

set -e
echo "[Proxmox Network] Configuring bridges..."

INTERFACES_FILE="/etc/network/interfaces"

# Check if vmbr1 already exists
if grep -q "vmbr1" "$INTERFACES_FILE"; then
    echo "vmbr1 already configured"
else
    cat >> "$INTERFACES_FILE" << 'EOF'

# Recon Framework — Agent Network (isolated, no WAN)
auto vmbr1
iface vmbr1 inet static
    address 10.10.10.1/24
    bridge-ports none
    bridge-stp off
    bridge-fd 0
    # No gateway — agents isolated from internet by default
    # Routing to targets is handled by operator VM iptables
EOF
    echo "vmbr1 added to /etc/network/interfaces"
fi

# Apply without full restart
ifreload -a 2>/dev/null || systemctl restart networking

# Verify
ip addr show vmbr1 && echo "[OK] vmbr1 is UP at 10.10.10.1"

echo ""
echo "Next steps:"
echo "  1. Create Ubuntu 22.04 VM (ID 9000) with:"
echo "     - net0: virtio,bridge=vmbr0  (WAN)"
echo "     - net1: virtio,bridge=vmbr1  (agent network)"
echo "  2. Run scripts/proxmox/setup_base_vm.sh inside the VM"
echo "  3. Shut down VM → Convert to Template in Proxmox UI"
echo "  4. Set PROXMOX_TEMPLATE_ID=9000 in .env"
