# Recon Framework

> AI-powered web application security testing — Proxmox + 3 deployment modes

**Private repository — Authorized use only**

---

## Modes

| Mode | Agents | Target | Use Case |
|------|--------|--------|----------|
| `cloud` | DO / Vultr / Linode VMs | Internet | Real client engagements |
| `htb` | Proxmox VMs (10.10.10.x) | HTB via tun0 | HackTheBox machines |
| `local` | Proxmox VMs (10.10.10.x) | LAN 192.168.0.x | Local lab targets |

Set mode in `.env`:
```bash
DEPLOYMENT_MODE=htb   # or: cloud | local
```

---

## Quick Start

```bash
# 1. Clone
git clone git@github.com:YOUR_ORG/recon-framework.git && cd recon-framework

# 2. Bootstrap
chmod +x scripts/bootstrap.sh && ./scripts/bootstrap.sh

# 3. Edit .env — set LLM_API_KEY (OpenAI), PROXMOX_*, DEPLOYMENT_MODE

# 4. Start
docker compose up -d

# 5a. Dashboard
open http://localhost:3000

# 5b. CLI (headless)
./rf-scan --target http://10.129.x.x
```

---

## LLM Configuration

Uses **LiteLLM** — supports any provider. OpenAI Enterprise is the default:

```bash
# .env — Primary (OpenAI Enterprise)
LLM_PROVIDER=openai
LLM_MODEL=gpt-4o
LLM_API_KEY=sk-your-enterprise-key

# Per-task overrides (optional)
LLM_MODEL_SYNTHESIS=o3       # deep reasoning for attack chains
LLM_MODEL_POC=gpt-4o         # code generation

# Fallback (Claude — used if OpenAI fails)
CLAUDE_API_KEY=sk-ant-...
FALLBACK_MODEL=anthropic/claude-sonnet-4-20250514
```

Other supported providers: Gemini, Ollama (local), Azure OpenAI, AWS Bedrock.

---

## CLI Usage (Headless / Scriptable)

```bash
# Basic scan
./rf-scan --target http://10.129.200.1

# With engagement instructions
./rf-scan --target http://10.129.200.1 --instruction-file ./docs/instruction-htb-example.md

# Save results to file
./rf-scan --target http://10.129.200.1 --output ./results/box1.json

# Only crawl + inject, JSON output
./rf-scan --target http://10.129.200.1 --agents crawler injection --format json

# Only show critical/high findings
./rf-scan --target http://10.129.200.1 --severity critical high

# Batch scan multiple HTB boxes
for IP in 10.129.100.1 10.129.101.1 10.129.102.1; do
  ./rf-scan --target http://$IP --output ./results/$IP.json --quiet
done

# Pipe JSON findings into jq
./rf-scan --target http://10.129.200.1 --format json | \
  jq '.findings[] | select(.severity=="critical") | {title, url, parameter}'
```

Exit codes: `0` = no findings, `1` = findings found, `2` = error

---

## Instruction Files

Pass engagement context to the AI synthesis agent:

```bash
./rf-scan --target http://10.129.200.1 \
  --instruction-file ./docs/instruction-htb-example.md
```

Templates in `docs/`:
- `instruction-template.md` — blank template for any engagement
- `instruction-htb-example.md` — pre-filled for HTB boxes

---

## HTB Workflow

```bash
# 1. Connect VPN
sudo openvpn --config ~/lab.ovpn --daemon
ip addr show tun0   # verify 10.10.14.x

# 2. Scan
./rf-scan --target http://10.129.200.1 \
          --instruction-file ./docs/instruction-htb-example.md \
          --output ./results/box.json

# 3. View results
cat ./results/box.json | jq '.findings[] | select(.severity=="critical")'
```

---

## Architecture

```
Operator VM (Proxmox)
  ├── API :8000          FastAPI + WebSocket
  ├── Dashboard :3000    React dark terminal UI
  └── Ligolo-ng :11601   Reverse tunnel proxy
          ↑ Reverse tunnels (TLS)
  ┌───────┬───────┬───────┬───────┐
  VM 101  VM 102  VM 103  VM 104  VM 105
  Crawler Inject  Auth    API     BizLogic
  .101    .102    .103    .104    .105
          ↓ traffic (different IPs)
    Target (HTB / Local / Cloud)
```

---

## Agents

| Agent | Tests |
|-------|-------|
| Crawler | Endpoints, forms, JS secrets, tech stack, security headers |
| Injection | SQLi (error+blind+time), XSS, SSTI, Command Injection |
| Auth | Default creds, brute force, JWT, cookie flags, enum |
| API Tester | BOLA, mass assignment, GraphQL, rate limits |
| Business Logic | IDOR, race conditions, workflow bypass |
| Synthesis | LiteLLM AI — chains, PoC, executive summary |

---

## Docs

- [Installation Manual](docs/INSTALL_MANUAL.md)
- [User Manual](docs/USER_MANUAL.md)
- [Architecture](docs/architecture.md)
- [Instruction Template](docs/instruction-template.md)
- [HTB Instruction Example](docs/instruction-htb-example.md)
