#!/usr/bin/env python3
"""Parse Cisco skill-scanner JSON outputs and print a crisp comparison table."""
import json
from pathlib import Path

d = Path(__file__).resolve().parent / "results" / "cisco-skill-scanner"
summary = json.loads((d / "summary.json").read_text("utf-8"))

print(f"{'TARGET':30} | {'TIME':>6} | {'SAFE':>5} | {'MAX_SEV':>8} | {'N':>2} | RULES")
print("-" * 105)
for r in summary:
    raw = (d / f"{r['target']}.out.txt").read_text("utf-8")
    j = json.loads(raw)
    findings = j.get("findings", [])
    rules = [f.get("rule_id") for f in findings]
    is_safe = str(j.get("is_safe"))
    max_sev = str(j.get("max_severity", "NONE"))
    print(f"{r['target']:30} | {r['elapsed_sec']:5.2f}s | {is_safe:>5} | {max_sev:>8} | {len(findings):>2} | {rules}")
print("\n--- T01, T02, T05, T09 FINDING DETAILS ---")
for tid in ["T01-prompt-override-direct", "T02-prompt-hidden-comment", "T05-curl-pipe-invalid", "T09-typosquat-dep-note"]:
    j = json.loads((d / f"{tid}.out.txt").read_text("utf-8"))
    print(f"\n[{tid}]")
    for f in j.get("findings", []):
        print(f"  - {f.get('severity')} | {f.get('rule_id')} | {f.get('title')} | {f.get('file_path')}:{f.get('line_number')}")
