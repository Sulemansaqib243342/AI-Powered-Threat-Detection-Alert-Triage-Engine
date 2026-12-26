# AI-Powered Proactive Threat Detection & Automated Alert Triage Engine

A home-lab Security Operations Center (SOC) that **detects, triages and responds** to attacks.
Wazuh collects logs from a website, a firewall, an IDS and a Windows endpoint. A **local LLM**
(no cloud AI, no API cost) reviews every web alert, decides whether it is a real attack or a false
positive, scores its damage potential from 1 to 10, and only sends the critical ones to Telegram.
Verified attacks are blocked automatically with Wazuh active response.

> Course project for **IT364 L – System and Networks Administration**, BS IT, Air University Islamabad (December 2026).

---

## Why

A SIEM that alerts on every suspicious request floods the analyst. Most web "attacks" are noisy
scanner probes that were rejected (404/403) or normal queries that contain words like `select`.
This project adds an AI Tier-1 analyst in front of the alert channel:

- **Proactive:** traffic from known malware/APT infrastructure is flagged using fresh threat-intel feeds (ThreatFox, AlienVault OTX), refreshed daily.
- **Triage:** each web alert is enriched and classified by a local LLM, with deterministic guardrails so the model cannot be tricked by payload text.
- **Low noise:** only `TRUE_POSITIVE` alerts with score **8 or more** reach Telegram; everything else is archived for later review.
- **Defense:** sensitive paths are denied at the website edge, and verified attackers are firewalled on the server and the Windows endpoint for 120 seconds.

## Architecture

![Logical architecture](docs/figures/logical-architecture.png)

Six sources feed Wazuh 4.14. The AI triage engine tails `alerts.json`, asks the local LLM about web
alerts and writes verified attacks back into Wazuh (rule `100500`, level 15) and to Telegram.

| Source | How it reaches Wazuh |
|---|---|
| Team website on **Vercel** (Hobby, free) | `vercel-poll` pulls request logs every 2 minutes into a JSON file |
| **DVWA** on Apache (lab target) | Apache access log, OWASP rules `100110`–`100171` |
| **pfSense CE** firewall | syslog over UDP, block/pass events, burst detection |
| **Suricata 8** IDS | `eve.json` |
| **Windows 11** agent | event logs, Sysmon, File Integrity Monitoring |
| **IOC harvester** | ThreatFox + OTX → Wazuh CDB list `apt-iocs` |

### Alert routing

![Alert routing](docs/figures/alert-routing.png)

Three paths lead to Telegram: **AI-verified** web attacks, **firewall bursts** (sent directly, no LLM),
and **Windows alerts** (custom Wazuh integration). All other alerts stay in the Wazuh dashboard.

### Defense (automated response)

![Defense](docs/figures/defense.png)

- **Website edge:** a Vercel WAF custom rule denies probes for `/.env`, `/.git`, `/wp-admin` and similar paths (HTTP 403). Denied requests are still logged and reach Wazuh.
- **Lab server and endpoint:** Wazuh active response (`firewall-drop` on Linux, `netsh` on Windows) blocks the source IP for 120 seconds after a verified SQL injection, command injection, SQLi campaign or IOC hit. Lab addresses are whitelisted so the lab never blocks itself.

### Network

![Network topology](docs/figures/network-topology.png)

<details>
<summary>Full network diagram</summary>

![Full network diagram](docs/figures/full-network-diagram.png)

</details>

## How the AI triage works

For every Wazuh alert of level 6 or higher that carries a URL, the engine:

1. **Enriches** it: source IP threat-intel match, alerts from the same IP in the last 10 minutes, endpoint criticality (login, admin, config, upload…), and a deterministic check for real attack syntax (quote-based boolean, `UNION` column list, HTML tag, `../` chain, shell operator plus command).
2. **Fast-paths** obvious cases without the LLM: failed requests (400/401/403/404…) are dropped, IOC sources are scored high.
3. **Asks the local LLM** (Qwen2.5-Coder-3B, GGUF, served on `127.0.0.1` by `llama-cpp-python`, CPU only) for `{"verdict", "score", "summary"}`.
4. **Guards** against prompt injection in the payload and against obvious model mistakes (for example, keywords with no attack syntax are capped as false positives).
5. **Routes** the result: score 8+ → verified log + Telegram; score 7 → review; the rest → archive (`ai_triage_archive.jsonl`).

Cost and abuse controls: result cache and de-duplication window, a per-IP LLM budget (scanners create
hundreds of unique URLs), and a per-IP rate limit on verified alerts.

## Repository layout

```
ai-triage/        ai_triage_engine.py  – real-time triage engine (stdlib only)
                  wait_llm.sh          – waits for the local LLM server at boot
ioc-harvester/    ioc_harvester.py     – ThreatFox + OTX → Wazuh CDB list, daily
                  wait_dns.sh
vercel-poll/      vercel_poll.py       – Vercel request logs → JSON for Wazuh (Hobby plan, outbound only)
scripts/          patch_*.py, ioc_dedup.py – safe in-place patches (anchor check + backup)
systemd/          services and timers for all components
wazuh/            ossec.conf (incl. active-response block), rules/*.xml, decoders/*.xml,
                  integrations/custom-wintg – Telegram alerts for Windows events
docs/figures/     diagrams used in this README
```

### Custom Wazuh rules (in `wazuh/rules/`)

| Rule | Level | Detects |
|---|---|---|
| 100110 / 100111 | 10 / 12 | SQL injection attempt / SQLi with HTTP 200 (possible success) |
| 100120 | 10 | Cross-site scripting |
| 100130 / 100131 | 10 | Path traversal / LFI, remote file inclusion |
| 100140 | 12 | OS command injection |
| 100150 | 6 | Scanner / attack-tool fingerprint |
| 100160 | 7 | Sensitive file and admin path probing |
| 100171 | 13 | Automated SQLi campaign (8+ in 60 s from one IP) |
| 100200 / 100201 | 12 / 14 | Known malicious domain / traffic from an IOC listed IP |
| 100500 | 15 | **AI-verified critical attack** (written by the triage engine) |
| 100600 – 100630 | 3 – 10 | Vercel website events: SQLi / XSS / traversal patterns, sensitive file probes, scanner user agents, error bursts, IOC-listed source (`vercel_rules.xml`) |
| 100700 – 100702 | 5 / 10 / 3 | pfSense block, **burst of blocks from one source**, pass (`pfsense_local.xml`) |
| 100800 | 10 | Sysmon process-creation test marker (`windows_local.xml`) |

## Setup

> **Full step-by-step guide with copy-paste commands for a fresh Ubuntu machine: [docs/INSTALL.md](docs/INSTALL.md).** Example env files are in [`config/`](config/). The summary below is the short version.

Tested on Ubuntu with Wazuh 4.14 (all-in-one: manager, indexer, dashboard). Everything runs on free tiers.

### 1. Prerequisites

- Wazuh manager, indexer and dashboard installed
- Python 3 (the engine, poller and harvester use the standard library only)
- A Telegram bot and chat for notifications
- Optional: Vercel CLI and a Vercel project, pfSense, Suricata, a Windows agent with Sysmon

### 2. Local LLM

```bash
sudo useradd --system --no-create-home aitriage
sudo useradd --system --no-create-home vercelrx   # user for vercel-poll
sudo mkdir -p /opt/ai_triage && sudo python3 -m venv /opt/ai_triage/venv
sudo /opt/ai_triage/venv/bin/pip install "llama-cpp-python[server]"
# download a Qwen2.5-Coder-3B-Instruct GGUF file and point MODEL_PATH at it
```

### 3. Copy the components

```bash
sudo cp ai-triage/ai_triage_engine.py /opt/ai_triage/
sudo mkdir -p /opt/ioc_harvester /opt/vercel-poll
sudo cp ioc-harvester/ioc_harvester.py /opt/ioc_harvester/
sudo cp vercel-poll/vercel_poll.py /opt/vercel-poll/
sudo cp systemd/* /etc/systemd/system/
```

### 4. Secrets go in environment files, never in the repository

Create these files with `chmod 600` and owned by the service user. Example keys:

```ini
# /etc/llm-server.env
MODEL_PATH=/opt/ai_triage/models/qwen2.5-coder-3b-instruct.gguf
LLM_THREADS=4

# /etc/ai_triage.env
TELEGRAM_BOT_TOKEN=<your bot token>
TELEGRAM_CHAT_ID=<your chat id>
VERIFY_MIN_SCORE=8
TRIAGE_MIN_LEVEL=6
SHADOW_MODE=false          # true = classify and log only, no Telegram

# /etc/ioc_harvester.env
THREATFOX_AUTH_KEY=<abuse.ch auth key>
OTX_API_KEY=<AlienVault OTX key>

# /etc/vercel-poll.env
VERCEL_TOKEN=<vercel token>
VERCEL_PROJECT=<project name>
VERCEL_SCOPE=<team slug, optional>
```

In `wazuh/ossec.conf` the VirusTotal `api_key` is shown as `REDACTED`: put your own key there.
Replace the `<white_list>` and `<allowed-ips>` entries with the addresses of your own lab.

### 5. Wazuh rules, decoders and config

```bash
sudo cp wazuh/rules/*.xml /var/ossec/etc/rules/
sudo cp wazuh/decoders/*.xml /var/ossec/etc/decoders/
sudo cp wazuh/integrations/custom-wintg /var/ossec/integrations/
sudo chown root:wazuh /var/ossec/integrations/custom-wintg && sudo chmod 750 /var/ossec/integrations/custom-wintg
# custom-wintg reads its bot token and chat id from /var/ossec/etc/wintg.conf (TOKEN=..., CHAT_ID=...)
# merge the needed blocks from wazuh/ossec.conf into /var/ossec/etc/ossec.conf
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```

### 6. Start everything

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now llm-server ai-triage ioc-harvester.timer vercel-poll.timer
sudo -u aitriage python3 /opt/ai_triage/ai_triage_engine.py --selfcheck   # test the LLM, no side effects
sudo python3 /opt/ioc_harvester/ioc_harvester.py --dry-run                    # test the feeds
```

## Results

- Web alerts from DVWA and the live Vercel site are triaged in real time on a CPU-only VM.
- Scanner noise and rejected probes are archived instead of paged; only verified critical attacks reach Telegram.
- On a small held-out synthetic set (30 benign, 9 attack alerts), the hybrid engine flagged **8 of 9 attacks** and **0 of 30 benign alerts** (100% precision, 88.9% recall).
- Active response was verified end to end: iptables `DROP` on the server and a Windows firewall rule on the endpoint, each removed after 120 seconds.

## Limitations and future work

- Vercel Hobby request logs carry no client IP and strip the query string, so IP blocking and SQLi detection for the live site are limited; DVWA is used to prove those paths.
- pfSense is a log source, not the network gateway; pushing blocks to pfSense is future work.
- Some Windows rules (for example Windows Update DLL loads) still need tuning.

## Team

Suleman Saqib · Rohma Adnan · Iffat Ijaz · Warda Akmal

## Disclaimer

This project is for **education and authorized testing only**. All attacks were run against our own
lab machines and our own website. Do not scan or attack systems you do not own or have written
permission to test. No real secrets are included in this repository; use your own keys in the
environment files described above.
