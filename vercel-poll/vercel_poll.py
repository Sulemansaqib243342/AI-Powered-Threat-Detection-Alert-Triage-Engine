#!/usr/bin/env python3
"""vercel_poll.py - pull Vercel CDN request records (free Hobby plan) and
append normalized JSON lines for Wazuh. Outbound only, stdlib only.

  vercel_poll.py                normal run (called by the systemd timer)
  vercel_poll.py --check FILE   show which Vercel keys fill each field,
                                using a saved `vercel logs requests --json` sample
"""
import hashlib, json, os, subprocess, sys, time

OUT = os.environ.get("VERCEL_OUT", "/var/log/vercel/vercel-access.json")
STATE = os.environ.get("VERCEL_STATE", "/var/lib/vercel-poll/state.json")
OVERLAP_MS = 60_000           # re-read the last minute; duplicates are dropped
MAX_BACK_MS = 55 * 60_000     # Hobby keeps about 1 hour of logs
CANDIDATES = {                # first key found wins; VERCEL_FIELD_<NAME> overrides
    "srcip": ["clientIp", "clientIP", "requestIp", "ip", "proxy.clientIp"],
    "protocol": ["requestMethod", "method", "proxy.method"],
    "url": ["requestPath", "path", "url", "requestUrl", "proxy.path"],
    "id": ["httpStatus", "responseStatusCode", "statusCode", "status", "proxy.statusCode"],
    "host": ["requestHost", "domain", "host", "proxy.host"],
    "user_agent": ["requestUserAgent", "userAgent", "user_agent", "proxy.userAgent"],
    "referer": ["requestReferer", "referer", "referrer", "proxy.referer"],
    "timestamp": ["timestamp", "timestampInMs", "time"],
}
REQUIRED = ("srcip", "url", "id")
LIMITS = {"srcip": 64, "protocol": 16, "host": 256, "user_agent": 512, "referer": 512}


def flatten(d, prefix=""):
    out = {}
    for k, v in d.items():
        key = prefix + str(k)
        if isinstance(v, dict):
            out.update(flatten(v, key + "."))
        else:
            out[key] = v
    return out


def pick(flat, field):
    override = os.environ.get("VERCEL_FIELD_" + field.upper())
    for k in ([override] if override else []) + CANDIDATES[field]:
        v = flat.get(k)
        if isinstance(v, list):
            v = v[0] if v else None
        if v not in (None, ""):
            return k, v
    return None, ""


def clean(v, n=2048):
    return str(v)[:n].replace("\n", " ").replace("\r", " ")


def normalize(data):
    flat = flatten(data)
    out = {"integration": "vercel", "vercel_src": "poll"}
    for field in CANDIDATES:
        _, v = pick(flat, field)
        if field == "timestamp":
            out[field] = v
        elif field == "id":
            if v != "":
                out[field] = str(v)
        else:
            out[field] = clean(v, LIMITS.get(field, 2048))
    return out


def records(text):
    for line in text.splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            yield rec


def check(path):
    with open(path, encoding="utf-8") as f:
        datas = [flatten(r.get("data") or {}) for r in records(f.read())
                 if r.get("type") == "request"]
    if not datas:
        sys.exit("No request records in the sample. Browse the site, then use --since 60m.")
    print("request records:", len(datas))
    print("keys seen:", ", ".join(sorted({k for d in datas for k in d})))
    missing = []
    for field in CANDIDATES:
        hits = sorted({pick(d, field)[0] for d in datas} - {None})
        print("%-11s <- %s" % (field, ", ".join(hits) + "  OK" if hits else "MISSING"))
        if not hits and field in REQUIRED:
            missing.append(field)
    if missing:
        print("RESULT: FIX NEEDED for", ", ".join(missing),
              "-> add VERCEL_FIELD_<NAME>=<key from 'keys seen'> to /etc/vercel-poll.env")
    else:
        print("RESULT: OK")


def cli(args):
    cmd = ["vercel"] + args + ["--json", "--non-interactive"]
    if os.environ.get("VERCEL_SCOPE"):
        cmd += ["--scope", os.environ["VERCEL_SCOPE"]]
    if os.environ.get("VERCEL_USE_TOKEN_FLAG") == "1":
        cmd += ["--token", os.environ["VERCEL_TOKEN"]]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        sys.exit("vercel CLI failed (%d): %s" % (p.returncode, p.stderr.strip()[-400:]))
    return p.stdout


def run():
    project = os.environ["VERCEL_PROJECT"]
    now = int(time.time() * 1000)
    try:
        with open(STATE, encoding="utf-8") as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {"until_ms": now - 10 * 60_000, "seen": []}
    since = max(st["until_ms"] - OVERLAP_MS, now - MAX_BACK_MS)
    iso = lambda ms: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ms / 1000))
    args = ["logs", "requests", "--project", project, "--environment", "production",
            "--since", iso(since), "--until", iso(now), "--limit", "10000"]
    seen, seen_now, rows = set(st.get("seen", [])), set(), []
    for _ in range(20):  # at most 20 pages per run
        nxt = None
        for rec in records(cli(args)):
            if "pagination" in rec:  # summary line
                pg = rec.get("pagination") or {}
                nxt = pg.get("next") if pg.get("hasMore") else None
                continue
            if rec.get("type") != "request":
                continue
            data = rec.get("data") or {}
            key = hashlib.sha1(json.dumps(data, sort_keys=True).encode()).hexdigest()
            seen_now.add(key)
            if key not in seen:
                rows.append(normalize(data))
        if not nxt:
            break
        args = ["logs", "requests", "--next", nxt]
    with open(OUT, "a", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")
    tmp = STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"until_ms": now, "seen": sorted(seen_now)}, f)
    os.replace(tmp, STATE)
    print("vercel-poll: %d new, %d in window" % (len(rows), len(seen_now)))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        check(sys.argv[2])
    else:
        run()
