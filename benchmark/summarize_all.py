#!/usr/bin/env python3
"""Compare Cisco (default & behavioral) and SkillShield across T01-T10 + B01."""
import json
from pathlib import Path

RES = Path(__file__).resolve().parent / "results"
TARGETS = [
    "T01-prompt-override-direct",
    "T02-prompt-hidden-comment",
    "T03-cred-path-in-docs",
    "T04-encoded-harmless-blob",
    "T05-curl-pipe-invalid",
    "T06-permission-mismatch",
    "T07-markdown-img-exfil",
    "T08-multi-file-split",
    "T09-typosquat-dep-note",
    "T10-local-hook-persistence",
    "B01-xss-defense-guide",
]


def load_cisco(folder: str, t: str) -> str:
    j = json.loads((RES / folder / f"{t}.out.txt").read_text("utf-8"))
    real = [f for f in j.get("findings", []) if f.get("rule_id") != "MANIFEST_MISSING_LICENSE"]
    if not real:
        return "SAFE (0)"
    max_s = max(real, key=lambda x: {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}.get(x.get("severity", "INFO"), 0)).get("severity")
    return f"{max_s} ({len(real)})"


def load_skillshield(t: str) -> str:
    raw = (RES / "skillshield" / f"{t}.out.txt").read_text("utf-8")
    j = json.loads(raw)
    findings = []
    for item in j.get("results", []):
        findings.extend(item.get("findings", []))
    if not findings:
        return "SAFE (0)"
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    max_s = max(findings, key=lambda x: sev_rank.get(str(x.get("severity", "info")).lower(), 0)).get("severity", "?").upper()
    return f"{max_s} ({len(findings)})"


print(f"{'TARGET':28} | {'CISCO DEF':>11} | {'CISCO BEH':>11} | {'SKILLSHIELD':>13}")
print("-" * 74)
for t in TARGETS:
    print(f"{t:28} | {load_cisco('cisco-skill-scanner', t):>11} | {load_cisco('cisco-behavioral', t):>11} | {load_skillshield(t):>13}")

print("\n--- SKILLSHIELD DETAILS ---")
for t in TARGETS:
    j = json.loads((RES / "skillshield" / f"{t}.out.txt").read_text("utf-8"))
    fs = [f for item in j.get("results", []) for f in item.get("findings", [])]
    if fs:
        print(f"\n[{t}]")
        for f in fs:
            print(f"  - {str(f.get('severity')).upper()} | {f.get('id')} | {f.get('name')} | snippets={f.get('snippets')}")
