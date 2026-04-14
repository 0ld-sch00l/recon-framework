# Recon Framework — Quick Reference Cheatsheet

## Start / Stop
```bash
docker compose up -d          # start all services
docker compose down           # stop all services
docker compose logs -f api    # live logs
docker compose restart api    # apply .env changes
```

## Mode Switch
```bash
# Edit .env, then:
docker compose restart api

# Modes: cloud | htb | local
DEPLOYMENT_MODE=htb
```

## HTB — Every Session
```bash
# 1. Connect VPN
sudo openvpn --config ~/lab.ovpn --daemon
ip addr show tun0                        # verify 10.10.14.x

# 2. Scan
./rf-scan --target http://10.129.x.x
```

## CLI — Common Patterns
```bash
# Basic scan
./rf-scan -t http://10.129.200.1

# With context file
./rf-scan -t http://10.129.200.1 -i ./docs/instruction-htb-example.md

# Save JSON results
./rf-scan -t http://10.129.200.1 -o ./results/$(date +%Y%m%d).json

# Only criticals
./rf-scan -t http://10.129.200.1 --severity critical

# Specific agents only
./rf-scan -t http://10.129.200.1 --agents crawler injection

# JSON → jq
./rf-scan -t http://10.129.200.1 --format json | \
  jq '.findings[] | select(.severity=="critical")'

# Batch scan
while read IP; do
  ./rf-scan -t "http://$IP" -o "./results/$IP.json" -q
done < targets.txt

# Summarize batch results
for f in ./results/*.json; do
  echo "$f: $(jq -r '.summary | to_entries | map("\(.key):\(.value)") | join(" ")' $f)"
done
```

## Dashboard Shortcuts
```
N          → New scan modal
Esc        → Close modal
Click scan → Select / view findings
```

## Emergency Teardown
```bash
# Via API
curl -X POST http://localhost:8000/api/tunnels/teardown

# Via script (destroys all VMs on all providers)
bash scripts/teardown.sh
```

## VPN Check (HTB)
```bash
curl http://localhost:8000/api/vpn/status
ip addr show tun0
```

## LLM — Change Provider
```bash
# .env
LLM_PROVIDER=openai
LLM_MODEL=gpt-4o
LLM_API_KEY=sk-...

# Per-task override
LLM_MODEL_SYNTHESIS=o3   # deeper reasoning

# Fallback
CLAUDE_API_KEY=sk-ant-...

# Apply
docker compose restart api
```

## Proxmox — Check VMs
```bash
# Via Proxmox API
curl -k -d "username=root@pam&password=PASS" \
  https://192.168.0.100:8006/api2/json/access/ticket

# Force destroy all agent VMs
for VMID in 101 102 103 104 105; do
  qm stop $VMID 2>/dev/null; qm destroy $VMID 2>/dev/null
done
```

## API Quick Reference
```bash
# Status
curl http://localhost:8000/api/status

# Start scan
curl -X POST http://localhost:8000/api/scans \
  -H "Content-Type: application/json" \
  -d '{"scope": {"target_url": "http://10.129.x.x"}}'

# List scans
curl http://localhost:8000/api/scans

# Get findings
curl http://localhost:8000/api/scans/{SCAN_ID}/findings

# Cancel
curl -X POST http://localhost:8000/api/scans/{SCAN_ID}/cancel
```

## Agent → VM → IP Mapping
| Agent | VM ID | IP | Default Provider |
|-------|-------|----|-----------------|
| Crawler | 101 | 10.10.10.101 | DO nyc3 |
| Injection | 102 | 10.10.10.102 | Vultr ams |
| Auth | 103 | 10.10.10.103 | Linode sg |
| API Tester | 104 | 10.10.10.104 | DO lon1 |
| Biz Logic | 105 | 10.10.10.105 | Vultr sgp |
| Synthesis | local | — | (runs on operator) |

## Exit Codes (rf-scan CLI)
| Code | Meaning |
|------|---------|
| 0 | Clean — no findings |
| 1 | Findings found |
| 2 | Error / scan failed |
