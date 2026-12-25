#!/usr/bin/env python3
"""Compare SkillLux v0.1 vs v0.1.1 alongside SkillShield & Cisco on B02-B16."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from skilllux.scanner import scan_directory

RES = ROOT / "benchmark" / "results" / "real-benign"
prev = json.loads((RES / "summary.json").read_text("utf-8"))
ben = ROOT / "benchmark" / "benign"

print(f"{'ID':38} | {'OLD SL':>13} | {'NEW SL':>13} | {'SKILLSHIELD':>12} | {'CISCO':>12}")
print("-" * 100)
new_rows = []
for r in prev:
    sl = scan_directory(ben / r["id"])
    h = sum(1 for f in sl["findings"] if f["severity"] == "high")
    m = sum(1 for f in sl["findings"] if f["severity"] == "medium")
    o = f"{r['skilllux']['level'].upper()}({r['skilllux']['high']}H/{r['skilllux']['med']}M)"
    n = f"{sl['level'].upper()}({h}H/{m}M)"
    ss = f"{r['skillshield']['sev']}({r['skillshield']['count']})"
    cc = f"{r['cisco']['sev']}({r['cisco']['count']})"
    print(f"{r['id']:38} | {o:>13} | {n:>13} | {ss:>12} | {cc:>12}")
    r_copy = dict(r)
    r_copy["skilllux_v011"] = {
        "level": sl["level"],
        "high": h,
        "med": m,
        "ms": sl["durationMs"],
        "rules": sorted({f["ruleId"] for f in sl["findings"] if f["severity"] in ("high", "medium")}),
    }
    new_rows.append(r_copy)

(RES / "summary_v011.json").write_text(json.dumps(new_rows, indent=2, ensure_ascii=False), encoding="utf-8")

print("\n--- REMAINING NEW SL MEDIUM/HIGH DETAILS ---")
for r in new_rows:
    if r["skilllux_v011"]["level"] != "pass":
        sl = scan_directory(ben / r["id"])
        hm = [f for f in sl["findings"] if f["severity"] in ("high", "medium")]
        print(f"\n[{r['id']}] ({len(hm)})")
        for f in hm[:6]:
            print(f"  - {f['severity']} | {f['ruleId']} | {f['file']}:{f['line']} | {f['title']}")
