#!/bin/bash
# Run on the Wazuh VM:  bash add-missing-files.sh
# 1) unpacks repo-files.zip (README + diagrams) and removes the zip from the repo
# 2) copies the live custom rules, decoders, ossec.conf and custom-wintg integration
# 3) redacts secrets, scans for leftovers, and only pushes if the scan is clean
set -e
REPO=~/AI-Powered-Threat-Detection-Alert-Triage-Engine
cd "$REPO"
git pull --ff-only || true
 
# ---- 1) README + diagrams from the uploaded zip
if [ -f repo-files.zip ]; then
  unzip -o repo-files.zip
  git rm -q repo-files.zip
fi
 
# ---- 2) live Wazuh files (custom rules/decoders only live in /var/ossec/etc)
# globs are expanded inside sudo because /var/ossec/etc is not readable by normal users
mkdir -p wazuh/rules wazuh/decoders wazuh/integrations
sudo sh -c "cp /var/ossec/etc/rules/*.xml '$REPO/wazuh/rules/'"
sudo sh -c "cp /var/ossec/etc/decoders/*.xml '$REPO/wazuh/decoders/'"
sudo cp /var/ossec/etc/ossec.conf "$REPO/wazuh/ossec.conf"
sudo sh -c "cp /var/ossec/integrations/custom-wintg* '$REPO/wazuh/integrations/'" || echo "custom-wintg not found, skipped"
sudo chown -R "$USER":"$USER" wazuh
 
# ---- 3) redact
sed -i -E 's#<(api_key|hook_url|password)>[^<]*</#<\1>REDACTED</#g' wazuh/ossec.conf
for f in wazuh/integrations/*; do
  [ -f "$f" ] || continue
  sed -i -E 's/[0-9]{8,10}:[A-Za-z0-9_-]{30,}/REDACTED_BOT_TOKEN/g' "$f"
  sed -i -E "s/((chat_id|CHAT_ID|token|TOKEN|api_key|API_KEY|secret|SECRET)[A-Za-z_]*[\"']?[[:space:]]*[=:][[:space:]]*[\"'])[^\"']+([\"'])/\1REDACTED\3/g" "$f"
done
 
# ---- scan: bot tokens, long keys, emails, public IPv4 (private/doc ranges allowed)
echo "=== SECRET SCAN ==="
HITS=$(grep -rnIE '[0-9]{8,10}:[A-Za-z0-9_-]{30,}|[A-Fa-f0-9]{40,}|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}' \
        --exclude-dir=.git . | grep -v 'example.wazuh.com' || true)
PUB=$(grep -rnoIE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' --exclude-dir=.git . \
      | grep -vE ':(10\.|127\.|0\.0\.0\.0|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|255\.|162\.159\.)' || true)
echo "$HITS"; echo "$PUB"
if [ -n "$HITS$PUB" ]; then
  echo ">>> Upar wali lines check karo. Agar koi asli secret/public IP hai to file edit karo,"
  echo ">>> phir yeh script dobara chalao. Abhi kuch push NAHI hua."
  exit 1
fi
echo "Scan clean."
 
git add -A
git status --short
git commit -m "Add README, diagrams, all custom rules/decoders, defense config and Windows Telegram integration (secrets redacted)"
git push
echo "PUSHED"
 
