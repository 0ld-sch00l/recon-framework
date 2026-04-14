#!/bin/bash
# scripts/bootstrap.sh — First time setup
set -e

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'

echo -e "${BLUE}"
echo "╔══════════════════════════════════════════════╗"
echo "║        Recon Framework — Bootstrap           ║"
echo "╚══════════════════════════════════════════════╝"
echo -e "${NC}"

# ── Prerequisites ─────────────────────────────────────────────
echo -e "${YELLOW}[1/7] Checking prerequisites...${NC}"
for cmd in docker curl openssl python3 git; do
    if command -v $cmd &>/dev/null; then
        echo -e "  ${GREEN}✓${NC} $cmd"
    else
        echo -e "  ${RED}✗ $cmd not found — install it first${NC}"; exit 1
    fi
done

# ── .env ──────────────────────────────────────────────────────
echo -e "\n${YELLOW}[2/7] Environment setup...${NC}"
if [ ! -f .env ]; then
    cp .env.example .env
    echo -e "${GREEN}✓ .env created${NC}"
    echo -e "${YELLOW}  ⚠ Edit .env with your API keys before continuing${NC}"
    echo -e "${YELLOW}  Required: CLAUDE_API_KEY, PROXMOX_HOST, PROXMOX_PASSWORD${NC}"
    read -p "  Press Enter after editing .env..."
else
    echo -e "${GREEN}✓ .env exists${NC}"
fi

# ── Secret key ────────────────────────────────────────────────
echo -e "\n${YELLOW}[3/7] Generating secret key...${NC}"
SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")
sed -i "s/generate_64_char_random_string_here/$SECRET/" .env
echo -e "${GREEN}✓ Secret key set${NC}"

# ── Directories ───────────────────────────────────────────────
echo -e "\n${YELLOW}[4/7] Creating directories...${NC}"
mkdir -p logs config/certs scan_results
echo -e "${GREEN}✓ Directories ready${NC}"

# ── Ligolo certs ──────────────────────────────────────────────
echo -e "\n${YELLOW}[5/7] Generating Ligolo-ng certificates...${NC}"
if [ ! -f config/certs/ligolo.crt ]; then
    openssl req -x509 -newkey rsa:4096 \
        -keyout config/certs/ligolo.key \
        -out config/certs/ligolo.crt \
        -days 365 -nodes \
        -subj "/CN=recon-framework/O=Security/C=US" 2>/dev/null
    echo -e "${GREEN}✓ Ligolo certs generated${NC}"
else
    echo -e "${GREEN}✓ Ligolo certs exist${NC}"
fi

# ── Ligolo binary ─────────────────────────────────────────────
echo -e "\n${YELLOW}[6/7] Downloading Ligolo-ng...${NC}"
LIGOLO_VER="0.6.2"
if [ ! -f scripts/ligolo-proxy ]; then
    wget -q "https://github.com/nicocha30/ligolo-ng/releases/download/v${LIGOLO_VER}/ligolo-ng_proxy_${LIGOLO_VER}_linux_amd64.tar.gz" \
         -O /tmp/ligolo.tar.gz
    tar xzf /tmp/ligolo.tar.gz -C scripts/ 2>/dev/null || true
    [ -f scripts/proxy ] && mv scripts/proxy scripts/ligolo-proxy
    chmod +x scripts/ligolo-proxy 2>/dev/null || true
    rm -f /tmp/ligolo.tar.gz
    echo -e "${GREEN}✓ Ligolo-ng downloaded${NC}"
else
    echo -e "${GREEN}✓ Ligolo-ng exists${NC}"
fi

# ── Docker build ──────────────────────────────────────────────
echo -e "\n${YELLOW}[7/7] Building containers...${NC}"
docker compose build --quiet
echo -e "${GREEN}✓ Containers built${NC}"

# ── Make rf-scan executable ───────────────────────────────────
chmod +x rf-scan
echo -e "${GREEN}✓ rf-scan CLI ready${NC}"

# ── Done ──────────────────────────────────────────────────────
MODE=$(grep DEPLOYMENT_MODE .env | cut -d= -f2)
echo -e "\n${GREEN}"
echo "╔══════════════════════════════════════════════╗"
echo "║          Bootstrap Complete! ✓               ║"
echo "╚══════════════════════════════════════════════╝"
echo -e "${NC}"
echo -e "Mode: ${YELLOW}${MODE}${NC}"
echo ""
echo -e "  ${BLUE}Start:${NC}      docker compose up -d"
echo -e "  ${BLUE}Dashboard:${NC}  http://localhost:3000"
echo -e "  ${BLUE}API:${NC}        http://localhost:8000/api/docs"
echo -e "  ${BLUE}CLI:${NC}        ./rf-scan --target http://10.129.x.x"
echo -e "  ${BLUE}Logs:${NC}       docker compose logs -f api"
echo ""

if [ "$MODE" = "htb" ]; then
    echo -e "${YELLOW}HTB Mode:${NC} Connect VPN before scanning:"
    echo -e "  sudo openvpn --config ~/lab.ovpn --daemon"
    echo -e "  ip addr show tun0   # verify 10.10.14.x"
    echo ""
fi
if [ "$MODE" = "local" ]; then
    echo -e "${YELLOW}Local Mode:${NC} Ensure targets are reachable at 192.168.0.x"
    echo ""
fi
