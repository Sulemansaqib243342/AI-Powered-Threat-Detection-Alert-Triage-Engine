#!/usr/bin/env python3
"""
ioc_harvester.py
Fetch fresh IOCs from abuse.ch ThreatFox and AlienVault OTX, write them as a
Wazuh CDB list (/var/ossec/etc/lists/apt-iocs) and reload Wazuh.

Usage (run as root):
  ioc_harvester.py                 normal daily run
  ioc_harvester.py --dry-run       fetch + print stats, change nothing
  ioc_harvester.py --test-ip IP    add one manual test IOC (skips feed download)
  ioc_harvester.py --remove-test   remove manual test IOCs (skips feed download)
"""
import argparse
import grp
import ipaddress
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

ENV_FILE = "/etc/ioc_harvester.env"
LIST_PATH = "/var/ossec/etc/lists/apt-iocs"
STATE_DIR = "/var/lib/ioc_harvester"
STATE_PATH = os.path.join(STATE_DIR, "state.json")
PREV_LIST = os.path.join(STATE_DIR, "apt-iocs.prev")
ANALYSISD = "/var/ossec/bin/wazuh-analysisd"

THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
OTX_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed"
USER_AGENT = "ioc-harvester/1.0 (wazuh-lab)"

RETENTION_DAYS = 14      # keep an IOC this long after it was last seen in a feed
MIN_CONFIDENCE = 75      # ThreatFox confidence filter (0-100)
MAX_ENTRIES = 100000     # hard cap for the CDB list
OTX_MAX_PAGES = 20
PLACEHOLDER = "203.0.113.254:placeholder-empty-list\n"  # TEST-NET, keeps list non-empty

DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

log = logging.getLogger("ioc_harvester")


# ----------------------------------------------------------------- helpers
def load_env():
    if not os.path.exists(ENV_FILE):
        return
    with open(ENV_FILE) as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def safe(text, maxlen=40):
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(text or "unknown")).strip("_")
    return cleaned[:maxlen] or "unknown"


def http_json(url, headers=None, payload=None, timeout=60):
    hdrs = {"User-Agent": USER_AGENT}
    hdrs.update(headers or {})
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(
        url, data=data, headers=hdrs, method="POST" if data else "GET"
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def normalize(kind, value):
    """Return a clean CDB key, or None if the value is unusable."""
    v = (value or "").strip().lower()
    if kind == "ip":
        try:
            ip = ipaddress.ip_address(v)
        except ValueError:
            return None
        # public IPv4 only: never blocklist private/reserved/test ranges
        return v if ip.version == 4 and ip.is_global else None
    if kind == "domain":
        return v if DOMAIN_RE.match(v) else None
    if kind == "hash":
        return v if HASH_RE.match(v) else None
    return None


# ------------------------------------------------------------------- feeds
def fetch_threatfox(auth_key, days):
    resp = http_json(
        THREATFOX_URL,
        {"Auth-Key": auth_key},
        {"query": "get_iocs", "days": max(1, min(days, 7))},
    )
    if resp.get("query_status") != "ok":
        raise RuntimeError("ThreatFox query_status=%s" % resp.get("query_status"))
    found = {}
    for item in resp.get("data") or []:
        try:
            if int(item.get("confidence_level") or 0) < MIN_CONFIDENCE:
                continue
        except (TypeError, ValueError):
            continue
        ioc = (item.get("ioc") or "").strip()
        ioc_type = item.get("ioc_type")
        if ioc_type == "ip:port":
            key = normalize("ip", ioc.rsplit(":", 1)[0])
        elif ioc_type == "domain":
            key = normalize("domain", ioc)
        elif ioc_type in ("md5_hash", "sha256_hash"):
            key = normalize("hash", ioc)
        else:
            key = None  # URLs skipped: ':' is not allowed inside CDB keys
        if key:
            malware = item.get("malware_printable") or item.get("malware")
            found[key] = "threatfox_%s_%s" % (
                safe(malware), safe(item.get("threat_type"), 20)
            )
    return found


def fetch_otx(api_key, days):
    since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime(
        "%Y-%m-%dT%H:%M:%S+00:00"
    )
    url = "%s?limit=50&modified_since=%s" % (OTX_URL, urllib.parse.quote(since, safe=""))
    found, pages = {}, 0
    while url and pages < OTX_MAX_PAGES:
        resp = http_json(url, {"X-OTX-API-KEY": api_key})
        for pulse in resp.get("results") or []:
            label = "otx_%s" % safe(pulse.get("name"), 30)
            for ind in pulse.get("indicators") or []:
                itype, value = ind.get("type"), ind.get("indicator")
                if itype == "IPv4":
                    key = normalize("ip", value)
                elif itype in ("domain", "hostname"):
                    key = normalize("domain", value)
                elif itype in ("FileHash-MD5", "FileHash-SHA1", "FileHash-SHA256"):
                    key = normalize("hash", value)
                else:
                    key = None
                if key:
                    found[key] = label
        url = resp.get("next")
        pages += 1
    return found


# ------------------------------------------------------------ state + list
def load_state():
    try:
        with open(STATE_PATH) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_state(state):
    os.makedirs(STATE_DIR, mode=0o750, exist_ok=True)
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(state, fh)
    os.replace(tmp, STATE_PATH)


def build_list_text(state):
    newest = sorted(state.items(), key=lambda kv: kv[1]["ts"], reverse=True)[:MAX_ENTRIES]
    lines = ["%s:%s\n" % (k, v["v"]) for k, v in sorted(newest, key=lambda kv: kv[0])]
    return "".join(lines) or PLACEHOLDER


def write_list(text):
    os.makedirs(STATE_DIR, mode=0o750, exist_ok=True)
    if os.path.exists(LIST_PATH):
        shutil.copy2(LIST_PATH, PREV_LIST)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(LIST_PATH), prefix=".apt-iocs.")
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.chmod(tmp, 0o660)
    try:
        os.chown(tmp, 0, grp.getgrnam("wazuh").gr_gid)
    except KeyError:
        log.warning("group 'wazuh' not found, leaving default ownership")
    os.replace(tmp, LIST_PATH)


def validate_and_reload():
    test = subprocess.run([ANALYSISD, "-t"], capture_output=True, text=True)
    if test.returncode != 0:
        log.error("wazuh-analysisd -t failed:\n%s", (test.stdout + test.stderr)[-1500:])
        return False
    res = subprocess.run(["systemctl", "restart", "wazuh-manager"],
                         capture_output=True, text=True)
    if res.returncode != 0:
        log.error("restart failed: %s", res.stderr.strip())
        return False
    time.sleep(15)
    state = subprocess.run(["systemctl", "is-active", "wazuh-manager"],
                           capture_output=True, text=True).stdout.strip()
    log.info("wazuh-manager is %s", state)
    return state == "active"


# -------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Wazuh IOC harvester (ThreatFox + AlienVault OTX)")
    ap.add_argument("--dry-run", action="store_true", help="fetch and print stats only")
    ap.add_argument("--no-reload", action="store_true", help="write list but do not restart Wazuh")
    ap.add_argument("--days", type=int, default=1, help="look-back window in days (1-7)")
    ap.add_argument("--test-ip", metavar="IP", help="add a manual test IOC, skip feeds")
    ap.add_argument("--remove-test", action="store_true", help="remove manual test IOCs, skip feeds")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format="%(asctime)s %(levelname)s %(message)s")
    if os.geteuid() != 0:
        sys.exit("Run as root: sudo python3 %s" % sys.argv[0])

    load_env()
    now = int(time.time())
    state = load_state()
    manual = bool(args.test_ip or args.remove_test)
    stats = {}

    if args.remove_test:
        for k in [k for k, v in state.items() if v["v"].startswith("manual-test")]:
            del state[k]
    if args.test_ip:
        try:
            ipaddress.ip_address(args.test_ip)
        except ValueError:
            sys.exit("invalid IP: %s" % args.test_ip)
        state[args.test_ip] = {"v": "manual-test", "ts": now}

    if not manual:
        sources = [
            ("threatfox", "THREATFOX_AUTH_KEY", lambda k: fetch_threatfox(k, args.days)),
            ("otx", "OTX_API_KEY", lambda k: fetch_otx(k, args.days)),
        ]
        failures = 0
        for name, env_name, fetch in sources:
            key = os.environ.get(env_name)
            if not key:
                log.error("%s: %s missing in %s", name, env_name, ENV_FILE)
                failures += 1
                continue
            try:
                found = fetch(key)
            except urllib.error.HTTPError as exc:
                log.error("%s: HTTP %s (check the API key)", name, exc.code)
                failures += 1
                continue
            except Exception as exc:  # network, JSON, API error
                log.error("%s: %s", name, exc)
                failures += 1
                continue
            stats[name] = len(found)
            for k, label in found.items():
                state[k] = {"v": label, "ts": now}
        if failures == len(sources):
            log.error("all feeds failed, list left untouched")
            return 1

    cutoff = now - RETENTION_DAYS * 86400
    state = {k: v for k, v in state.items() if v["ts"] >= cutoff}

    n_ip = sum(1 for k in state if IPV4_RE.match(k))
    n_hash = sum(1 for k in state if HASH_RE.match(k))
    log.info("fetched=%s | list total=%d (ips=%d domains=%d hashes=%d)",
             stats, len(state), n_ip, len(state) - n_ip - n_hash, n_hash)

    if args.dry_run:
        log.info("dry-run: nothing written")
        return 0

    text = build_list_text(state)
    old = open(LIST_PATH).read() if os.path.exists(LIST_PATH) else ""
    if text == old:
        save_state(state)
        log.info("list unchanged, no reload needed")
        return 0

    write_list(text)
    if args.no_reload:
        save_state(state)
        log.info("list written, reload skipped")
        return 0

    if validate_and_reload():
        save_state(state)
        log.info("done: %s updated and Wazuh reloaded", LIST_PATH)
        return 0

    log.error("reload failed, restoring previous list")
    if os.path.exists(PREV_LIST):
        shutil.copy2(PREV_LIST, LIST_PATH)
        subprocess.run(["systemctl", "restart", "wazuh-manager"])
    return 1


if __name__ == "__main__":
    sys.exit(main())
