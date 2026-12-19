import re, shutil, sys, py_compile
p = "/opt/ai_triage/ai_triage_engine.py"
s = open(p).read()
if '("ioc", ctx["srcip"]' in s: sys.exit("Already patched")
block = '''key = ("ioc", ctx["srcip"], ctx["status"][:1])
now = time.time()
hit = self.cache.get(key)
if hit and now - hit["ts"] < cfg.dedup_window:
    hit["count"] += 1
    self.stats["cache_hit"] += 1
    res = mk("TRUE_POSITIVE", 9, "Repeat traffic from known malicious source.", "cache")
    res["duplicate"] = True
    return res
self.cache[key] = {"res": mk("TRUE_POSITIVE", 9, "IOC source.", "threat_intel"), "ts": now, "count": 1}
'''
s2, n = re.subn(r'(?m)^( +)(self\.stats\["fast_ioc"\] \+= 1\n)',
    lambda m: "".join(m[1] + l for l in block.splitlines(True)) + m[1] + m[2], s)
if n != 1: sys.exit("ABORT: line not found, nothing changed")
shutil.copy2(p, p + ".bak-ioc")
open(p, "w").write(s2)
py_compile.compile(p, doraise=True)
print("IOC DEDUP OK")
