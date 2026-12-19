# Installation guide

Goal: on a fresh Ubuntu machine, copy and paste the commands below and get the same system as the lab:
Wazuh + local LLM triage + IOC feeds + Vercel log polling + active response + Telegram alerts.

> **Legend.** Everything here is taken from the files in this repository (paths, ports, user names, env variable names).
> Steps marked **⚠ not verified from the repo** depend on things that are not in the repository
> (third-party installers, Windows/pfSense UIs, package names). Check them against the vendor documentation.

**Contents:** [0 Requirements](#0-requirements) · [1 Wazuh](#1-install-wazuh) · [2 Get the code](#2-get-the-code) · [3 Service users and folders](#3-service-users-and-folders) · [4 Wazuh rules and config](#4-wazuh-rules-decoders-and-config) · [5 Local LLM](#5-local-llm-server) · [6 AI triage engine](#6-ai-triage-engine) · [7 IOC harvester](#7-ioc-harvester) · [8 Vercel poller](#8-vercel-poller) · [9 Telegram for Windows alerts](#9-telegram-for-windows-alerts-custom-wintg) · [10 Active response](#10-active-response-defense) · [11 Optional sources](#11-optional-log-sources) · [12 Verify](#12-verify-end-to-end) · [13 Change for your network](#13-what-to-change-on-another-machine) · [Troubleshooting](#troubleshooting)

---

## 0. Requirements

| Item | Notes |
|---|---|
| Ubuntu server (lab used Ubuntu 26.04 per the shipped `ossec.conf` header) | 22.04 / 24.04 are the usual Wazuh targets. **⚠ not verified from the repo** which versions you can use. |
| RAM | Wazuh all-in-one needs about 4 GB by itself. The 3B model needs roughly 2 to 3 GB more (`--use_mlock true`). Plan **8 GB**; the lab VM ran with about 1.5 to 1.9 GB spare. |
| CPU / disk | 4 threads recommended (`LLM_THREADS`), 50 GB disk. |
| Internet | Outbound only (Wazuh packages, PyPI, model download, ThreatFox, OTX, Telegram, Vercel). |
| Accounts / keys | Telegram bot (BotFather), abuse.ch ThreatFox Auth-Key, AlienVault OTX key, Vercel token (optional, only for the website log source). All free. |

All commands run as a normal user with `sudo`.

## 1. Install Wazuh

The repo targets **Wazuh 4.14** (manager, indexer, dashboard on one machine).

```bash
sudo apt update && sudo apt install -y curl unzip git
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```

The installer prints the dashboard `admin` password at the end. Save it.
**⚠ not verified from the repo:** the exact installer URL and whether your Ubuntu release is supported; see the Wazuh quickstart.

Check: `sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard` (all `active`), then open `https://<server-ip>` .

## 2. Get the code

```bash
sudo apt install -y git
git clone https://github.com/Sulemansaqib243342/AI-Powered-Threat-Detection-Alert-Triage-Engine.git ~/triage
cd ~/triage
```

## 3. Service users and folders

```bash
# packages used by the components (curl is required: the engine sends Telegram through curl)
sudo apt install -y python3 python3-venv python3-pip python3-dev build-essential cmake curl xz-utils

# service accounts used by the systemd units
sudo useradd --system --no-create-home --shell /usr/sbin/nologin aitriage
sudo useradd --system --no-create-home --shell /usr/sbin/nologin vercelrx
sudo usermod -aG wazuh aitriage            # lets the engine read /var/ossec/logs/alerts/alerts.json

# folders and log files
sudo mkdir -p /opt/ai_triage/models /opt/ioc_harvester /opt/vercel-poll /var/log/vercel /var/lib/ai_triage /var/lib/ioc_harvester
sudo touch /var/log/ai_verified_attacks.log /var/log/ai_triage_archive.jsonl /var/log/vercel/vercel-access.json
sudo chown aitriage:wazuh /var/log/ai_verified_attacks.log /var/log/ai_triage_archive.jsonl
sudo chmod 640 /var/log/ai_verified_attacks.log /var/log/ai_triage_archive.jsonl
sudo chown -R aitriage:aitriage /var/lib/ai_triage
sudo chown -R vercelrx:vercelrx /var/log/vercel
sudo chmod 755 /var/log/vercel && sudo chmod 644 /var/log/vercel/vercel-access.json
```


## 4. Wazuh rules, decoders and config

### 4.1 Copy rules, decoders and the Telegram integration

```bash
cd ~/triage
sudo cp wazuh/rules/*.xml      /var/ossec/etc/rules/
sudo cp wazuh/decoders/*.xml   /var/ossec/etc/decoders/
sudo chown root:wazuh /var/ossec/etc/rules/*.xml /var/ossec/etc/decoders/*.xml
sudo chmod 660 /var/ossec/etc/rules/*.xml /var/ossec/etc/decoders/*.xml
```

### 4.2 Create the CDB lists the rules and `ossec.conf` refer to

The shipped `ossec.conf` lists `apt-iocs`, `urlhaus-domains` and `malicious-ioc/*` under `<ruleset>`. Wazuh will not start if a listed file is missing, so create them first (the IOC harvester fills `apt-iocs` later):

```bash
cd /var/ossec/etc/lists
sudo mkdir -p malicious-ioc
for f in apt-iocs urlhaus-domains malicious-ioc/malicious-ip malicious-ioc/malicious-domains malicious-ioc/malware-hashes; do
  [ -e "$f" ] || echo "placeholder.invalid:none" | sudo tee "$f" >/dev/null
done
sudo chown -R root:wazuh /var/ossec/etc/lists
sudo chmod 660 /var/ossec/etc/lists/apt-iocs /var/ossec/etc/lists/urlhaus-domains /var/ossec/etc/lists/malicious-ioc/*
```

`urlhaus-domains` is used by rule 100200. **The repo has no script that fills it**, so it stays a placeholder unless you add your own feed.

### 4.3 Merge the config (do **not** overwrite your `ossec.conf`)

`wazuh/ossec.conf` is a copy of the lab server's file. It contains lab-specific values (indexer certificate paths, whitelisted lab IPs, cluster block, agent id). Overwriting a fresh install with it can break the indexer connection. Instead, back up your file and **append** the blocks below.

```bash
sudo cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak
sudo nano /var/ossec/etc/ossec.conf        # paste the blocks below at the end of the file
```

```xml
<ossec_config>
  <!-- custom lists used by the rules -->
  <ruleset>
    <list>etc/lists/apt-iocs</list>
    <list>etc/lists/urlhaus-domains</list>
  </ruleset>

  <!-- log sources -->
  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/apache2/access.log</location>
  </localfile>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/ai_verified_attacks.log</location>
  </localfile>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/vercel/vercel-access.json</location>
  </localfile>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/suricata/eve.json</location>
  </localfile>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/ossec/logs/active-responses.log</location>
  </localfile>

  <!-- pfSense firewall logs arrive as syslog over UDP -->
  <remote>
    <connection>syslog</connection>
    <port>5514</port>
    <protocol>udp</protocol>
    <allowed-ips>PFSENSE_IP</allowed-ips>          <!-- CHANGE -->
  </remote>

  <!-- Telegram alerts for Windows events -->
  <integration>
    <name>custom-wintg</name>
    <rule_id>550,553,554</rule_id>
    <alert_format>json</alert_format>
  </integration>
  <integration>
    <name>custom-wintg</name>
    <level>10</level>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
```

The engine reads `/var/ossec/logs/alerts/alerts.json` (Wazuh writes it by default; the lab had `<jsonout_output>yes</jsonout_output>` in `<global>`).
The lab also had a `<location>/var/log/apache2/error.log</location>` source and `<location>/var/log/pfsense.log</location>`; both are optional.

If you do not use a source (no Apache, no Suricata, no pfSense), leave out its block. Wazuh only logs a warning for a missing file, but a missing **list** file is fatal (section 4.2).

The defense block (`AR-DEFENSE-LAB`) goes in at [section 10](#10-active-response-defense).

### 4.4 Validate and restart

```bash
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```
If the test prints an error, fix it before restarting (restore with `sudo cp /var/ossec/etc/ossec.conf.bak /var/ossec/etc/ossec.conf`).

The only `REDACTED` value in the repo copy of `wazuh/ossec.conf` is the VirusTotal `api_key`. It is not needed by this project; do not paste it into your config unless you use that integration.

## 5. Local LLM server

`systemd/llm-server.service` runs `llama_cpp.server` from `/opt/ai_triage/venv` on `127.0.0.1:8080` with `--n_ctx 2048`, `--chat_format chatml`, `--use_mlock true`.

```bash
sudo python3 -m venv /opt/ai_triage/venv
sudo /opt/ai_triage/venv/bin/pip install --upgrade pip
sudo /opt/ai_triage/venv/bin/pip install "llama-cpp-python[server]"    # compiles on CPU, takes several minutes
```

Download the model (the lab used **Qwen2.5-Coder-3B-Instruct** as a GGUF file):

```bash
sudo /opt/ai_triage/venv/bin/pip install -U huggingface_hub
sudo /opt/ai_triage/venv/bin/hf download Qwen/Qwen2.5-Coder-3B-Instruct-GGUF \
  qwen2.5-coder-3b-instruct-q4_k_m.gguf --local-dir /opt/ai_triage/models
```
The official repository `Qwen/Qwen2.5-Coder-3B-Instruct-GGUF` exists. **⚠ not verified:** the exact file name and quantization (`q4_k_m` is an assumption; this repo only says "Qwen2.5-Coder GGUF"). List the files in that repository and adjust the name and `MODEL_PATH` if it differs. Any chatml-compatible Qwen2.5-Coder-3B GGUF works.

```bash
sudo cp ~/triage/config/llm-server.env.example /etc/llm-server.env
sudo nano /etc/llm-server.env          # check MODEL_PATH, LLM_THREADS = number of CPU cores
sudo chown root:aitriage /etc/llm-server.env && sudo chmod 640 /etc/llm-server.env
sudo chown -R aitriage:aitriage /opt/ai_triage/models

sudo cp ~/triage/systemd/llm-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now llm-server
```

Wait about a minute, then: `curl -s http://127.0.0.1:8080/v1/models` should return JSON. Logs: `journalctl -u llm-server -f`.

## 6. AI triage engine

Pure Python standard library. It needs `curl` (installed in section 3).

```bash
sudo cp ~/triage/ai-triage/ai_triage_engine.py ~/triage/ai-triage/wait_llm.sh /opt/ai_triage/
sudo chmod 755 /opt/ai_triage/wait_llm.sh
sudo chown -R aitriage:aitriage /opt/ai_triage/ai_triage_engine.py

sudo cp ~/triage/config/ai_triage.env.example /etc/ai_triage.env
sudo nano /etc/ai_triage.env           # fill TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID
sudo chown root:aitriage /etc/ai_triage.env && sudo chmod 640 /etc/ai_triage.env
```

**Telegram bot:** in Telegram talk to `@BotFather`, send `/newbot`, copy the token. Send any message to your new bot, then open `https://api.telegram.org/bot<TOKEN>/getUpdates` and copy `"chat":{"id":...}`.

```bash
sudo cp ~/triage/systemd/ai-triage.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo -u aitriage python3 /opt/ai_triage/ai_triage_engine.py --selfcheck      # asks the LLM about 2 sample alerts, no side effects
sudo systemctl enable --now ai-triage
journalctl -u ai-triage -f
```

Optional: the unit does not call `wait_llm.sh`. To make the engine wait for the LLM at boot, add `ExecStartPre=/opt/ai_triage/wait_llm.sh` under `[Service]` in `ai-triage.service`.

Useful modes: `--replay 20` classifies the last 20 in-scope alerts read-only; `SHADOW_MODE=true` in `/etc/ai_triage.env` classifies and logs without sending Telegram.

## 7. IOC harvester

Pulls fresh indicators from abuse.ch ThreatFox and AlienVault OTX into the Wazuh list `apt-iocs`, then validates and restarts Wazuh (daily 12:00, `Persistent=true`).

Get the keys: ThreatFox **Auth-Key** from your abuse.ch account, **OTX API key** from your otx.alienvault.com account (both free).

```bash
sudo cp ~/triage/ioc-harvester/ioc_harvester.py ~/triage/ioc-harvester/wait_dns.sh /opt/ioc_harvester/
sudo chmod 755 /opt/ioc_harvester/wait_dns.sh

sudo cp ~/triage/config/ioc_harvester.env.example /etc/ioc_harvester.env
sudo nano /etc/ioc_harvester.env       # THREATFOX_AUTH_KEY, OTX_API_KEY
sudo chown root:root /etc/ioc_harvester.env && sudo chmod 600 /etc/ioc_harvester.env

sudo cp ~/triage/systemd/ioc-harvester.service ~/triage/systemd/ioc-harvester.timer /etc/systemd/system/
sudo systemctl daemon-reload

sudo python3 /opt/ioc_harvester/ioc_harvester.py --dry-run      # fetches and prints counts, changes nothing
sudo systemctl start ioc-harvester.service                      # first real run, restarts wazuh-manager
sudo systemctl enable --now ioc-harvester.timer
tail /var/log/ioc_harvester.log
```

Test entries: `sudo python3 /opt/ioc_harvester/ioc_harvester.py --test-ip 203.0.113.77` adds one manual test IOC; `--remove-test` removes it.

## 8. Vercel poller

Only needed if you want your own Vercel-hosted website as a log source (free Hobby plan; its logs are kept about 1 hour, so the poller runs every 2 minutes).

The current Vercel CLI needs **Node.js 22 or newer**, but Ubuntu's `apt` package is older (Node 18 on 24.04). Install Node 22 from nodejs.org into `/usr/local` (the service looks for `vercel` in `/usr/local/bin`):

```bash
cd /tmp
ARCH=$(dpkg --print-architecture | sed 's/amd64/x64/')
NODE=$(curl -fsS https://nodejs.org/dist/latest-v22.x/SHASUMS256.txt | grep -oE "node-v22[0-9.]+-linux-$ARCH.tar.xz" | head -1)
curl -fsSO https://nodejs.org/dist/latest-v22.x/$NODE
sudo tar -xJf $NODE -C /usr/local --strip-components=1 --exclude=CHANGELOG.md --exclude=LICENSE --exclude=README.md
node --version                                  # v22.x
sudo npm install -g vercel
vercel --version
sudo mkdir -p /var/lib/vercel-poll && sudo chown vercelrx:vercelrx /var/lib/vercel-poll
sudo cp ~/triage/vercel-poll/vercel_poll.py /opt/vercel-poll/

sudo cp ~/triage/config/vercel-poll.env.example /etc/vercel-poll.env
sudo nano /etc/vercel-poll.env         # VERCEL_TOKEN (Vercel > Account Settings > Tokens), VERCEL_PROJECT, optional VERCEL_SCOPE
sudo chown root:vercelrx /etc/vercel-poll.env && sudo chmod 640 /etc/vercel-poll.env

sudo cp ~/triage/systemd/vercel-poll.service ~/triage/systemd/vercel-poll.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start vercel-poll.service
journalctl -u vercel-poll -n 30 --no-pager
sudo systemctl enable --now vercel-poll.timer
```

If the log shows `vercel CLI failed`, set `VERCEL_USE_TOKEN_FLAG=1` in `/etc/vercel-poll.env`. If fields are missing, save a sample with `vercel logs requests --project <name> --json > sample.json` and run `python3 -I /opt/vercel-poll/vercel_poll.py --check sample.json`; it prints which `VERCEL_FIELD_<NAME>=` override to add.
**⚠ not verified from the repo:** the `vercel logs requests` subcommand and its output format depend on the Vercel CLI version.

Limits on the free plan: request logs have **no client IP** and no query string, so IP blocking and SQL injection detection on the live site are limited (DVWA is used for those).

The Vercel WAF rule from the Defense section is configured in the Vercel dashboard (Project > Firewall > Custom rules): deny paths such as `/.env`, `/.git`, `/wp-admin`. It is not part of the repo files.

## 9. Telegram for Windows alerts (custom-wintg)

`wazuh/integrations/custom-wintg` sends a Telegram message for alerts from the agent named **`windows-agent`**: Wazuh level 10 or higher, or file-integrity events (rules 550, 553, 554) under `C:\malware-lab-test`. It sends at most one message per rule every 600 seconds.

```bash
sudo cp ~/triage/wazuh/integrations/custom-wintg /var/ossec/integrations/
sudo chown root:wazuh /var/ossec/integrations/custom-wintg && sudo chmod 750 /var/ossec/integrations/custom-wintg

sudo cp ~/triage/config/wintg.conf.example /var/ossec/etc/wintg.conf
sudo nano /var/ossec/etc/wintg.conf     # TOKEN=...  CHAT_ID=...
sudo chown root:wazuh /var/ossec/etc/wintg.conf && sudo chmod 640 /var/ossec/etc/wintg.conf
sudo systemctl restart wazuh-manager
```
(The `<integration>` blocks were added in section 4.3.) Log: `/var/ossec/logs/wintg.log`.

### Windows agent

**⚠ not verified from the repo** (the Windows side is not in the repository):

1. Install the Wazuh agent MSI for 4.14 from the Wazuh documentation, with manager address `SERVER_IP` and **agent name `windows-agent`** (the integration filters on that name).
2. Install Sysmon with any configuration that logs process creation (event 1). Rule `100800` fires when a command line contains `sysmon-lab-test`.
3. In the agent's `ossec.conf` add the Sysmon channel (`Microsoft-Windows-Sysmon/Operational`, `eventchannel`) and a real-time `<directories>` entry for `C:\malware-lab-test` if you want file-integrity alerts.
4. The lab agent had id `002`. If yours differs, change `agent_id` in section 10.

## 10. Active response (defense)

On a verified web attack (rules 100110, 100111, 100140, 100171, 100201) the source IP is blocked for **120 seconds** on the server (`firewall-drop`, iptables) and on the Windows agent (`netsh`). Append this to `/var/ossec/etc/ossec.conf`:

```xml
<ossec_config>
  <!-- AR-DEFENSE-LAB -->
  <active-response>
    <disabled>no</disabled>
    <command>firewall-drop</command>
    <location>local</location>
    <rules_id>100110,100111,100140,100171,100201</rules_id>
    <timeout>120</timeout>
  </active-response>
  <active-response>
    <disabled>no</disabled>
    <command>netsh</command>
    <location>defined-agent</location>
    <agent_id>002</agent_id>                       <!-- CHANGE to your Windows agent id -->
    <rules_id>100110,100111,100140,100171,100201</rules_id>
    <timeout>120</timeout>
  </active-response>
</ossec_config>
```

**Whitelist your own machines** in the `<global>` section so you can never block yourself (one line per address: your admin PC, the server itself, the gateway, the firewall):

```xml
<global>
  <white_list>YOUR_ADMIN_PC_IP</white_list>
  <white_list>SERVER_IP</white_list>
  <white_list>GATEWAY_IP</white_list>
</global>
```

Then: `sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager`.
`firewall-drop` needs `iptables` on the server (`sudo apt install -y iptables`). **⚠ not verified from the repo** for Ubuntu releases that default to nftables.

## 11. Optional log sources

All of these are optional; the core engine works with only the Apache or Vercel source.

**DVWA on Apache (lab web target, rules 100110 to 100171)**
```bash
sudo apt install -y apache2 php php-mysqli mariadb-server git
sudo git clone https://github.com/digininja/DVWA /var/www/html/DVWA
```
Then follow the DVWA README to create its database and config. Wazuh reads `/var/log/apache2/access.log` (already in section 4.3), and the `apache` decoder is built in. **⚠ not verified from the repo:** the lab's exact DVWA setup.

**Suricata IDS** (`eve.json` is already read in section 4.3): install `suricata`, set the monitored interface in `/etc/suricata/suricata.yaml`, run `sudo suricata-update`. The lab used Suricata 8.0.3 on the second network interface with the ET Open rules and one custom rule (sid 1000001) that is **not in this repository**.

**pfSense firewall:** in pfSense go to *Status > System Logs > Settings*, enable **remote logging**, remote log server `SERVER_IP:5514`, content: **Firewall events**. The server accepts it because of the `<remote>` syslog block in section 4.3 (`allowed-ips` must be the pfSense address). The decoder `pfsense-nohost` and rules 100700 to 100702 handle the log format; rule 100701 (many blocks from one source) triggers the direct "FIREWALL BURST" Telegram message.

**Windows agent / Sysmon:** see section 9.

## 12. Verify end to end

**1. Services**
```bash
systemctl is-active wazuh-manager llm-server ai-triage
systemctl list-timers | grep -E "ioc-harvester|vercel-poll"
```

**2. LLM**
```bash
sudo -u aitriage python3 /opt/ai_triage/ai_triage_engine.py --selfcheck
```

**3. Rules load** (replace the line with one from your own Apache log format if needed):
```bash
echo '203.0.113.50 - - [19/Dec/2026:10:00:00 +0000] "GET /login.php?id=1%27%20UNION%20SELECT%20user,password%20FROM%20users--%20- HTTP/1.1" 200 512 "-" "sqlmap/1.8"' | sudo /var/ossec/bin/wazuh-logtest
```
It should end with a rule from the 1001xx range.

**4. Real alert through the whole chain** (start the engine first: on its very first start it skips alerts that already exist, so only alerts created afterwards are triaged; 203.0.113.50 is a documentation address, safe to use):
```bash
echo '203.0.113.50 - - [19/Dec/2026:10:00:00 +0000] "GET /login.php?id=1%27%20UNION%20SELECT%20user,password%20FROM%20users--%20- HTTP/1.1" 200 512 "-" "sqlmap/1.8"' | sudo tee -a /var/log/apache2/access.log
```
Within a minute you should see:
- the Wazuh alert in `/var/ossec/logs/alerts/alerts.json` (rule 100111)
- `journalctl -u ai-triage -n 20` shows the verdict and score
- if verdict is `TRUE_POSITIVE` and score is 8 or more: a line in `/var/log/ai_verified_attacks.log`, a **Telegram message**, and a rule **100500** alert in the dashboard
- active response: `sudo iptables -L -n | grep 203.0.113.50` shows a DROP for 120 seconds, and dashboard rules 651 and 652 appear

(The model decides the score, so a borderline result may be archived instead. Look in `/var/log/ai_triage_archive.jsonl`.)

**5. Telegram direct test**
```bash
curl -s "https://api.telegram.org/bot<TOKEN>/sendMessage" -d chat_id=<CHAT_ID> -d text="triage install test"
```

**6. IOC proactive test**
```bash
sudo python3 /opt/ioc_harvester/ioc_harvester.py --test-ip 203.0.113.77
# then send a web request line with source 203.0.113.77 as in step 4: rule 100201 (level 14)
sudo python3 /opt/ioc_harvester/ioc_harvester.py --remove-test
```

**7. Vercel:** `tail /var/log/vercel/vercel-access.json` shows JSON lines after you browse your site; rule 100600 appears in the dashboard.

## 13. What to change on another machine

| What | Where |
|---|---|
| Server IP, admin PC, gateway, firewall IPs (whitelist) | `<white_list>` entries in `ossec.conf` |
| pfSense address | `<allowed-ips>` in the syslog `<remote>` block, and the pfSense remote log target |
| Windows agent id | `<agent_id>` in the `netsh` active response |
| Windows agent name | must be `windows-agent`, or edit `AGENT` in `custom-wintg` |
| Telegram bot token and chat id | `/etc/ai_triage.env` and `/var/ossec/etc/wintg.conf` |
| ThreatFox and OTX keys | `/etc/ioc_harvester.env` |
| Vercel token, project, scope | `/etc/vercel-poll.env` |
| Model file and CPU threads | `/etc/llm-server.env` |
| Alert threshold | `VERIFY_MIN_SCORE` (default 8), `TRIAGE_MIN_LEVEL` (default 6) in `/etc/ai_triage.env` |
| Block time | `<timeout>` (seconds) in the active-response blocks |
| Protected folder for Windows FIM alerts | `FIM_PATH` in `custom-wintg` |
| Install folders | `/opt/ai_triage`, `/opt/ioc_harvester`, `/opt/vercel-poll`: also change the `ExecStart` lines in `systemd/*.service` |

## Troubleshooting

| Symptom | Check |
|---|---|
| `wazuh-manager` will not start after merging config | `sudo /var/ossec/bin/wazuh-analysisd -t` names the problem; usually a missing list file (section 4.2) |
| Engine says "telegram not configured" | `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` empty in `/etc/ai_triage.env` |
| Engine cannot read alerts | `id aitriage` must include group `wazuh`; restart the service after `usermod` |
| No LLM answer / timeouts | `journalctl -u llm-server`; model path, free RAM, `LLM_TIMEOUT` |
| Telegram works with curl but not from the engine | the engine needs `curl` installed and IPv4 reachability to `api.telegram.org`; some networks block Telegram, use a VPN or your own relay |
| `ioc_harvester` "check the API key" | wrong ThreatFox Auth-Key or OTX key |
| Active response never blocks | source IP is whitelisted (by design), or `/var/ossec/logs/active-responses.log` shows why |
| You blocked yourself | `sudo iptables -F` clears it right away; the block also expires after 120 s |

> Lab use only. Run attacks only against systems you own.
