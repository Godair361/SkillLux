#!/usr/bin/env python3
"""Embed real SkillLux v0.1.1 scan snapshots for all 6 CURATED_PRESETS into prototype/index.html
so double-clicking index.html directly via file:// displays the exact same 6 easy-to-understand
real GitHub + synthetic examples (still refreshed live when served via run_skilllux.py!).
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from skilllux.scanner import scan_directory
from skilllux.server import CURATED_PRESETS

embedded = {}
for item in CURATED_PRESETS:
    r = scan_directory(item["path"])
    r["presetId"] = item["id"]
    r["sourceTag"] = item["sourceTag"]
    r["group"] = item.get("group", "real")
    r["plainTitle"] = item["plainTitle"]
    r["plainNote"] = item["plainNote"]

    # Keep only SKILL.md + up to 4 referenced files per example so index.html stays fast offline
    needed_files = []
    for k in r["files"].keys():
        if k.lower().endswith("skill.md") and k not in needed_files:
            needed_files.append(k)
    for f in r["findings"]:
        if f["file"] not in needed_files and len(needed_files) < 5:
            needed_files.append(f["file"])
    slim_files = {}
    for k in needed_files:
        if k in r["files"]:
            lines = r["files"][k].splitlines()
            max_needed = max([f["line"] for f in r["findings"] if f["file"] == k] or [0])
            if len(lines) > 120 and max_needed <= 100:
                slim_files[k] = "\n".join(lines[:120]) + "\n\n... (示例内嵌预览已省略后续行；通过 run_skilllux.py 打开可看完整文件)"
            elif len(lines) > 260:
                start = max(0, max_needed - 40)
                end = min(len(lines), max_needed + 40)
                slim_files[k] = "\n".join(lines[:end]) if start < 40 else "\n".join(lines[:min(len(lines), max_needed + 30)])
            else:
                slim_files[k] = r["files"][k]
    r["files"] = slim_files
    embedded[item["id"]] = r

html_path = ROOT / "prototype" / "index.html"
html = html_path.read_text("utf-8")

js_json = json.dumps(embedded, ensure_ascii=False)
# Prevent accidental </script> sequence inside embedded SKILL.md content
js_json = js_json.replace("</script>", "<\\/script>").replace("</SCRIPT>", "<\\/SCRIPT>")

start_marker = "    const PRESETS = {"
end_marker = "\n    // Lightweight real client-side static rules"
s_idx = html.find(start_marker)
e_idx = html.find(end_marker)
assert s_idx != -1 and e_idx != -1, f"Markers not found: s={s_idx}, e={e_idx}"

new_block = f"    const PRESETS = {js_json};\n"
updated = html[:s_idx] + new_block + html[e_idx:]

# Also ensure initial currentReport references a valid key in the new PRESETS
updated = updated.replace('let currentReport = PRESETS["risk-demo"];', 'let currentReport = Object.values(PRESETS)[0];')

html_path.write_text(updated, encoding="utf-8")
print(f"[+] Embedded {len(embedded)} real presets into prototype/index.html (snapshot size: {round(len(js_json.encode('utf-8'))/1024, 1)} KB)")
