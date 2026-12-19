import sys, shutil, time, subprocess, os
P = "/opt/ai_triage/ai_triage_engine.py"
src = open(P, encoding="utf-8").read()
ANCHOR = """        if srcip:
            self.note(srcip, rid, now)
        if rid in SELF_RULE_IDS or level < self.cfg.min_level:
"""
if "FW_BURST_NOTIFY" in src:
    sys.exit("already patched")
if src.count(ANCHOR) != 1:
    sys.exit("anchor count = %d, not patching" % src.count(ANCHOR))
NEW = """        if srcip:
            self.note(srcip, rid, now)
        # FW_BURST_NOTIFY: pfSense burst (rule 100701) -> direct Telegram, no LLM, once per source per 10 min
        if rid == "100701":
            seen = getattr(self, "_fw_seen", None)
            if seen is None:
                seen = self._fw_seen = {}
            if now - seen.get(srcip, 0) > 600:
                seen[srcip] = now
                telegram_send(self.cfg, (
                    "<b>FIREWALL BURST</b> (pfSense, level %d)\\n"
                    "<b>Source:</b> %s\\n"
                    "<b>Wazuh rule:</b> 100701 %s\\n"
                    "<b>Path:</b> direct rule alert (no LLM)"
                ) % (level, html.escape(srcip), html.escape(str(rule.get("description", ""))[:100])), priority=1)
            return None
        if rid in SELF_RULE_IDS or level < self.cfg.min_level:
"""
bak = P + ".bak-fw-" + time.strftime("%Y%m%d%H%M%S")
shutil.copy2(P, bak)
open(P, "w", encoding="utf-8").write(src.replace(ANCHOR, NEW))
py = "/opt/ai_triage/venv/bin/python"
if not os.path.exists(py):
    py = "python3"
r = subprocess.run([py, "-m", "py_compile", P], capture_output=True, text=True)
if r.returncode != 0:
    shutil.copy2(bak, P)
    sys.exit("compile failed, rolled back:\n" + r.stderr)
print("PATCHED OK, backup:", bak)
