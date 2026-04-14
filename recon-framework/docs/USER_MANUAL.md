# User Manual — Recon Framework v3

## Table of Contents
1. [Starting the Framework](#1-starting-the-framework)
2. [Dashboard Walkthrough](#2-dashboard-walkthrough)
3. [Running a Scan — Dashboard](#3-running-a-scan--dashboard)
4. [Running a Scan — CLI (Headless)](#4-running-a-scan--cli-headless)
5. [Instruction Files](#5-instruction-files)
6. [LLM Configuration](#6-llm-configuration)
7. [Switching Modes](#7-switching-modes)
8. [HTB Workflow](#8-htb-workflow)
9. [Local Lab Workflow](#9-local-lab-workflow)
10. [Reading Findings](#10-reading-findings)
11. [Attack Chains](#11-attack-chains)
12. [Emergency Teardown](#12-emergency-teardown)
13. [API Reference](#13-api-reference)
14. [Legal Guidelines](#14-legal-guidelines)

---

## 1. Starting the Framework

```bash
# Start all services
docker compose up -d

# HTB mode — connect VPN first
sudo openvpn --config ~/lab.ovpn --daemon
ip addr show tun0          # verify you got 10.10.14.x

# Open dashboard
http://localhost:3000

# Check status
curl http://localhost:8000/api/status
```

Stop everything:
```bash
docker compose down
```

View logs:
```bash
docker compose logs -f api       # API + orchestrator
docker compose logs -f ligolo    # Tunnel proxy
```

---

## 2. Dashboard Walkthrough

```
┌─────────┬──────────────────────────┬──────────┐
│  Scan   │                          │ Tunnels  │
│  List   │     Findings Panel       │          │
│         │                          ├──────────┤
│  (left) │       (center)           │  Events  │
│         │                          │  Feed    │
└─────────┴──────────────────────────┴──────────┘
│                  Status Bar                    │
└────────────────────────────────────────────────┘
```

**Top bar** — Active mode badge (CLOUD/HTB/LOCAL), VPN status (HTB only), connection dot, emergency TEARDOWN button.

**Scan list** — All scans with live status dots and animated phase progress bars.

**Findings panel** — All findings for selected scan. Severity filter buttons. Click any finding to expand evidence, payload, and remediation.

**Tunnel sessions** — Live view of active Proxmox/cloud VMs and their exit IPs.

**Events feed** — Real-time stream of phase changes, findings discovered, errors.

**Status bar** — Operator IP, Proxmox host, active scan count.

Keyboard shortcuts: `N` = new scan, `Esc` = close modal.

---

## 3. Running a Scan — Dashboard

1. Click **+ New Scan** or press `N`
2. Enter target URL:
   - HTB: `http://10.129.x.x` or `http://10.129.x.x:8080`
   - Local: `http://192.168.0.50`
   - Cloud: `https://target.com`
3. Select agents (all enabled by default)
4. Adjust rate limit (lower = stealthier)
5. Click **Launch Scan**

---

## 4. Running a Scan — CLI (Headless)

The `rf-scan` CLI is scriptable, pipeable, and works without the dashboard open.

### Basic usage

```bash
# Simple scan
./rf-scan --target http://10.129.200.1

# Specific agents only
./rf-scan --target http://10.129.200.1 --agents crawler injection auth

# Save results to JSON
./rf-scan --target http://10.129.200.1 --output ./results/box1.json

# Only show critical and high findings
./rf-scan --target http://10.129.200.1 --severity critical high

# JSON output mode (for piping)
./rf-scan --target http://10.129.200.1 --format json

# One-line summary mode
./rf-scan --target http://10.129.200.1 --format summary

# Quiet — suppress progress, only print findings
./rf-scan --target http://10.129.200.1 --quiet
```

### Pipeline patterns

```bash
# Grep for criticals
./rf-scan -t http://10.129.200.1 --format json | \
  jq '.findings[] | select(.severity=="critical") | {title,url,parameter}'

# Extract all payloads
./rf-scan -t http://10.129.200.1 --format json | \
  jq -r '.findings[].evidence.payload // empty'

# Batch scan from file
while read IP; do
  ./rf-scan --target "http://$IP" \
            --output "./results/$IP.json" \
            --quiet
done < targets.txt

# Scan + alert if critical found (exit code 1)
./rf-scan -t http://10.129.200.1 --severity critical
if [ $? -eq 1 ]; then
  echo "CRITICAL FINDINGS — check results"
fi
```

### Exit codes
| Code | Meaning |
|------|---------|
| `0` | Scan complete, no findings (at selected severity) |
| `1` | Scan complete, findings found |
| `2` | Error (API unreachable, scan failed) |

### All CLI options

```
--target, -t      Target URL (required)
--agents, -a      Agents to run (default: all 5)
--instruction-file, -i   Markdown context file
--output, -o      Save JSON results to file
--format, -f      Output format: text|json|summary
--rate-limit      Requests per second (default: 30)
--max-depth       Crawler depth (default: 5)
--severity        Filter findings by severity level
--quiet, -q       Suppress progress output
--api-url         Override API URL (default: localhost:8000)
```

---

## 5. Instruction Files

Pass engagement context to the AI synthesis agent using a markdown file.
This improves attack chain quality and executive summary relevance.

```bash
./rf-scan --target http://10.129.200.1 \
          --instruction-file ./docs/instruction-htb-example.md
```

Or via the API:
```bash
curl -X POST http://localhost:8000/api/scans \
  -H "Content-Type: application/json" \
  -d '{
    "scope": {"target_url": "http://10.129.200.1"},
    "agents": ["crawler","injection","auth"],
    "instructions": "Focus on the /api/v2/users endpoint. Previous engagement found IDOR here."
  }'
```

**Templates available in `docs/`:**
- `instruction-template.md` — blank template for any engagement
- `instruction-htb-example.md` — pre-filled for HTB boxes

What to include for best results:
- Out-of-scope paths to avoid
- Credentials for authenticated testing
- Known previous vulnerabilities to retest
- Specific endpoints or functionality to focus on
- Business context that changes impact severity

---

## 6. LLM Configuration

The framework uses **LiteLLM** — supports any provider automatically.

### OpenAI Enterprise (recommended)

```bash
# .env
LLM_PROVIDER=openai
LLM_MODEL=gpt-4o
LLM_API_KEY=sk-your-enterprise-key
LLM_API_BASE=https://api.openai.com/v1

# Optional: different model per task
LLM_MODEL_SYNTHESIS=o3        # deep reasoning for attack chains
LLM_MODEL_COORDINATOR=gpt-4o  # fast orchestration decisions
LLM_MODEL_POC=gpt-4o          # exploit code generation

# Fallback if OpenAI fails
CLAUDE_API_KEY=sk-ant-...
FALLBACK_MODEL=anthropic/claude-sonnet-4-20250514
```

### Other providers

```bash
# Anthropic Claude only
LLM_PROVIDER=anthropic
LLM_MODEL=claude-sonnet-4-20250514
LLM_API_KEY=sk-ant-...

# Google Gemini
LLM_PROVIDER=google
LLM_MODEL=gemini-2.5-pro
LLM_API_KEY=your-google-key

# Local Ollama (fully offline)
LLM_PROVIDER=ollama
LLM_MODEL=llama3.1:8b
LLM_API_BASE=http://localhost:11434

# Azure OpenAI
LLM_PROVIDER=azure
LLM_MODEL=gpt-4o
LLM_API_KEY=your-azure-key
LLM_API_BASE=https://YOUR-RESOURCE.openai.azure.com/
```

After changing LLM settings: `docker compose restart api`

### Model selection guide

| Task | Recommended | Why |
|------|-------------|-----|
| Attack chain building | `o3` or `o4-mini` | Deep multi-step reasoning |
| PoC code generation | `gpt-4o` | Best code quality |
| Executive summary | `gpt-4o` | Best prose |
| Batch overnight scans | `gpt-4o-mini` | Cost efficient |

### Cost estimate (OpenAI Enterprise)

| Scenario | Cost |
|----------|------|
| Single full scan (~50 findings) | ~$0.06 |
| 10 HTB boxes | ~$0.60 |
| 100 HTB boxes | ~$6.00 |
| Daily lab scanning | ~$1.80/day |

---

## 7. Switching Modes

Edit `.env`:
```bash
DEPLOYMENT_MODE=cloud   # production engagements
DEPLOYMENT_MODE=htb     # HackTheBox via OpenVPN
DEPLOYMENT_MODE=local   # local lab 192.168.0.x
```

Then restart:
```bash
docker compose restart api
```

The dashboard mode badge updates automatically.

---

## 8. HTB Workflow

```bash
# 1. Connect VPN
sudo openvpn --config ~/lab.ovpn --daemon
ip addr show tun0   # verify 10.10.14.x

# 2. Verify VPN status in framework
curl http://localhost:8000/api/vpn/status

# 3. Quick scan
./rf-scan --target http://10.129.200.1

# 4. Full scan with HTB context
./rf-scan --target http://10.129.200.1 \
          --instruction-file ./docs/instruction-htb-example.md \
          --output ./results/$(date +%Y%m%d)-box.json

# 5. Read findings
cat ./results/*.json | jq '.findings | group_by(.severity) | .[] | {severity: .[0].severity, count: length}'

# Between boxes — just change IP, no mode change needed
./rf-scan --target http://10.129.201.1
```

**Switching HTB VPN files:**
```bash
sudo pkill openvpn
sudo openvpn --config ~/new-lab.ovpn --daemon
ip addr show tun0   # verify new IP
```

---

## 9. Local Lab Workflow

```bash
# Set mode
sed -i 's/DEPLOYMENT_MODE=.*/DEPLOYMENT_MODE=local/' .env
docker compose restart api

# Scan local target
./rf-scan --target http://192.168.0.50

# Scan DVWA with creds in instruction file
./rf-scan --target http://192.168.0.50 \
          --instruction-file ./my-dvwa-instructions.md
```

Example local instruction file:
```markdown
## Target
DVWA on local Proxmox VM

## Authentication
- admin / password (low security setting)
- Test authenticated bypass of security controls

## Focus
- All injection types (SQLi, CMDi, XSS, CSRF)
- File upload bypass
- Brute force (already configured weak password)
```

---

## 10. Reading Findings

### Severity levels

| Level | CVSS | What it means |
|-------|------|---------------|
| CRITICAL 🔴 | 9-10 | Immediate exploitation, full compromise |
| HIGH 🟠 | 7-8.9 | Significant risk, easy to exploit |
| MEDIUM 🟡 | 4-6.9 | Requires conditions or chaining |
| LOW 🔵 | 0.1-3.9 | Minor risk, limited impact |
| INFO ⚪ | 0 | Informational — no direct risk |

### What each finding contains

- **Title** — Short vulnerability name
- **Description** — Technical explanation
- **URL** — Affected endpoint
- **Parameter** — Specific input field (if applicable)
- **OWASP Category** — OWASP Top 10 classification
- **CVSS Score** — Numeric severity
- **Evidence** — Exact request + response that triggered it
- **Payload** — The payload used to discover it
- **Remediation** — How to fix it

### Filtering (dashboard)
Use severity buttons: `ALL / CRIT / HIGH / MED / LOW / INFO`

### Filtering (CLI)
```bash
./rf-scan -t http://target --severity critical high
```

### Filtering (API)
```bash
curl "http://localhost:8000/api/scans/{id}/findings?severity=critical"
```

---

## 11. Attack Chains

Attack chains are the most valuable output — they connect multiple lower-severity findings into exploitable attack paths.

**Example:**
```
IDOR on /api/users/{id}       [Medium]
    +
Stored XSS in profile bio     [High]
    +
No HttpOnly on session cookie  [Medium]
    ↓
Full Account Takeover          [CRITICAL — CVSS 9.8]
```

Each chain includes:
- Exploitation steps (numbered)
- Business impact statement
- AI-generated Python PoC code
- Combined CVSS score

---

## 12. Emergency Teardown

If a scan crashes or you need to immediately destroy all VMs:

**Dashboard:** Click red ⚠ TEARDOWN button (appears when VMs are active)

**CLI:**
```bash
curl -X POST http://localhost:8000/api/tunnels/teardown
```

**Script (destroys everything across all providers):**
```bash
bash scripts/teardown.sh
```

This destroys all Proxmox VMs and removes iptables rules immediately.

---

## 13. API Reference

Base URL: `http://localhost:8000`
Interactive docs: `http://localhost:8000/api/docs`

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/health` | Health check + mode |
| GET | `/api/status` | Full server status |
| POST | `/api/scans` | Start new scan |
| GET | `/api/scans` | List all scans |
| GET | `/api/scans/{id}` | Scan details |
| GET | `/api/scans/{id}/findings` | All findings |
| POST | `/api/scans/{id}/cancel` | Cancel running scan |
| DELETE | `/api/scans/{id}` | Delete scan |
| GET | `/api/tunnels` | Active VM sessions |
| POST | `/api/tunnels/teardown` | Emergency destroy all |
| GET | `/api/vpn/status` | HTB VPN status (HTB mode) |
| GET | `/api/reports/{id}` | Scan report |

**WebSocket:** `ws://localhost:8000/ws`
Events: `init`, `scan_created`, `scan_updated`, `phase`, `finding`, `complete`, `error`

---

## 14. Legal Guidelines

**You must have explicit written authorization before scanning any target.**

| Target Type | Authorization |
|-------------|---------------|
| HTB machines | Implied within HTB platform scope |
| Local lab | You own the infrastructure |
| Production/cloud | Signed penetration testing agreement required |

Unauthorized scanning is illegal under the Computer Fraud and Abuse Act (USA), Computer Misuse Act (UK), and equivalent laws worldwide.

Always:
- Configure `excluded_paths` to avoid destructive endpoints
- Set `rate_limit` low enough to avoid unintentional DoS
- Use instruction files to document scope before scanning
- Keep all scan results confidential — they contain sensitive vulnerability data
