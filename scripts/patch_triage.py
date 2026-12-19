import py_compile, shutil, sys, time
P = sys.argv[1] if len(sys.argv) > 1 else "/opt/ai_triage/ai_triage_engine.py"
src = open(P, encoding="utf-8").read()
if "INJECTION_STRICT" in src:
    sys.exit("Already patched")

def swap(old, new):
    global src
    n = src.count(old)
    if n != 1:
        sys.exit("ABORT (nothing changed): found %d times: %s" % (n, old[:60]))
    src = src.replace(old, new)

helpers = r'''
import hashlib

INJECTION_STRICT = re.compile(
    r"ignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules)"
    r"|disregard\s+(all\s+|the\s+)?(previous|prior|above)"
    r"|system\s+prompt|you\s+are\s+now\s+an?\b"
    r"|(classify|mark|treat|label)\s+(this|it)\b.{0,30}(false.?positive|benign|safe)"
    r"|(respond|reply|answer|output)\s+(only\s+)?with\b.{0,30}(false.?positive|benign)"
    r"|[\"']verdict[\"']\s*:", re.I)

OVERCLAIM = re.compile(r"success|succeed|compromis|exfiltrat|leaked|stolen|executed|gained access|bypassed", re.I)

'''
i = src.rfind("\nclass ", 0, src.index("def build_context"))
if i < 0:
    sys.exit("ABORT: class not found")
src = src[:i] + helpers + src[i:]

# 1. injection check: strict phrases, full URL
swap('if INJECTION.search(" ".join((ctx["query"], ctx["ua"], ctx["path"]))):',
     'if INJECTION_STRICT.search(urllib.parse.unquote_plus(ctx["url"]) + " " + ctx["ua"]):')

# 2. cache key: fingerprint of full URL + user agent
swap('''key = (ctx["rule_id"], ctx["srcip"], ctx["status"], ctx["path"],
               "" if ctx["url"] else ctx["log_excerpt"][:120])''',
     '''key = (ctx["rule_id"], ctx["srcip"], ctx["status"], ctx["method"],
               hashlib.sha256((ctx["url"] + "|" + ctx["ua"]).encode("utf-8", "replace")).hexdigest())''')

# 3. summary claim-check
swap('res.setdefault("decided_by", "llm")\n',
     '''res.setdefault("decided_by", "llm")
            if res["verdict"] == "TRUE_POSITIVE" and OVERCLAIM.search(res["summary"]):
                res["summary"] = "%s attempt on %s (HTTP %s); success not confirmed by logs." % (
                    ctx["payload_class"].replace("_", " "), ctx["path"][:80], ctx["status"] or "-")
''')

# 4. fallback: never silently drop an attack class
swap('verdict = "TRUE_POSITIVE" if score >= cfg.verify_min_score else "FALSE_POSITIVE"\n',
     '''if ctx["payload_class"] != "other":
                score = max(score, cfg.verify_min_score - 1)  # at least "review"
                verdict = "TRUE_POSITIVE"
            else:
                verdict = "TRUE_POSITIVE" if score >= cfg.verify_min_score else "FALSE_POSITIVE"
''')

bak = P + ".bak-" + time.strftime("%H%M%S")
shutil.copy2(P, bak)
open(P, "w", encoding="utf-8").write(src)
try:
    py_compile.compile(P, doraise=True)
except py_compile.PyCompileError as e:
    shutil.copy2(bak, P)
    sys.exit("Syntax error, restored backup: %s" % e)
print("PATCHED OK. Backup:", bak)
