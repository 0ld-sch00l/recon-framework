#!/bin/bash
# scripts/start_ligolo.sh — Start Ligolo-ng proxy inside Docker
set -e

CERT=/certs/ligolo.crt
KEY=/certs/ligolo.key
PORT=${LIGOLO_PROXY_PORT:-11601}

# Install ligolo-proxy if not present
if [ ! -f /usr/local/bin/ligolo-proxy ]; then
    apt-get update -qq && apt-get install -y wget -qq
    wget -q "https://github.com/nicocha30/ligolo-ng/releases/download/v0.6.2/ligolo-ng_proxy_0.6.2_linux_amd64.tar.gz" \
         -O /tmp/ligolo.tar.gz
    tar xzf /tmp/ligolo.tar.gz -C /tmp/
    mv /tmp/proxy /usr/local/bin/ligolo-proxy 2>/dev/null || \
    mv /tmp/ligolo-proxy /usr/local/bin/ligolo-proxy 2>/dev/null || true
    chmod +x /usr/local/bin/ligolo-proxy
    rm -f /tmp/ligolo.tar.gz
fi

# Create TUN interface
ip tuntap add user root mode tun ligolo 2>/dev/null || true
ip link set ligolo up 2>/dev/null || true

echo "[Ligolo] Starting proxy on 0.0.0.0:${PORT}"
exec /usr/local/bin/ligolo-proxy \
    -laddr "0.0.0.0:${PORT}" \
    -certfile "$CERT" \
    -keyfile  "$KEY"
