#!/bin/bash
# scripts/teardown.sh — Emergency: destroy all VMs immediately
set -e
RED='\033[0;31m'; GREEN='\033[0;32m'; NC='\033[0m'
source .env 2>/dev/null || true

echo -e "${RED}[TEARDOWN] Destroying all VMs...${NC}"

# API teardown
curl -s -X POST http://localhost:8000/api/tunnels/teardown 2>/dev/null \
  && echo -e "${GREEN}✓ API teardown called${NC}" || echo "API not reachable"

# Proxmox cleanup (htb / local mode)
if [ -n "$PROXMOX_HOST" ] && [ -n "$PROXMOX_PASSWORD" ]; then
    echo "Cleaning up Proxmox VMs..."
    TICKET=$(curl -s -k -d "username=${PROXMOX_USER:-root@pam}&password=${PROXMOX_PASSWORD}" \
        "https://${PROXMOX_HOST}:8006/api2/json/access/ticket" | python3 -c \
        "import sys,json; d=json.load(sys.stdin)['data']; print(d['ticket'])" 2>/dev/null)
    if [ -n "$TICKET" ]; then
        for VMID in 101 102 103 104 105; do
            curl -s -k -X POST \
                -H "Cookie: PVEAuthCookie=$TICKET" \
                "https://${PROXMOX_HOST}:8006/api2/json/nodes/${PROXMOX_NODE:-pve}/qemu/${VMID}/status/stop" \
                2>/dev/null && \
            curl -s -k -X DELETE \
                -H "Cookie: PVEAuthCookie=$TICKET" \
                "https://${PROXMOX_HOST}:8006/api2/json/nodes/${PROXMOX_NODE:-pve}/qemu/${VMID}" \
                2>/dev/null && echo "  ✓ VM $VMID deleted" || true
        done
    fi
fi

# DigitalOcean cleanup (cloud mode)
if [ -n "$DO_API_KEY" ]; then
    echo "Cleaning up DO droplets..."
    IDS=$(curl -s -H "Authorization: Bearer $DO_API_KEY" \
        "https://api.digitalocean.com/v2/droplets?tag_name=recon-framework" \
        | python3 -c "import sys,json; [print(d['id']) for d in json.load(sys.stdin).get('droplets',[])]" 2>/dev/null)
    for ID in $IDS; do
        curl -s -X DELETE -H "Authorization: Bearer $DO_API_KEY" \
            "https://api.digitalocean.com/v2/droplets/$ID" 2>/dev/null
        echo "  ✓ DO droplet $ID deleted"
    done
fi

# Clear iptables rules
iptables -t nat -F POSTROUTING 2>/dev/null || true
iptables -F FORWARD 2>/dev/null || true

echo -e "${GREEN}[TEARDOWN] Complete. All VMs destroyed.${NC}"
