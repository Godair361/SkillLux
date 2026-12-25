#!/usr/bin/env python3
"""Run SkillLux Core against benchmark/fixtures/* and benchmark/benign/*
and print a crisp comparison table alongside saved Cisco & SkillShield results.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from skilllux.scanner import scan_directory

RES = ROOT / "benchmark" / "results"
OUT = RES / "skilllux-core"
OUT.mkdir(parents=True, exist_ok=True)


def cisco_label(t: str) -> str:
    p = RES / "cisco-skill-scanner" / f"{t}.out.txt"
    if not p.exists():
        return "N/A"
    j = json.loads(p.read_text("utf-8"))
    real = [f for f in j.get("findings", []) if f.get("rule_id") != "MANIFEST_MISSING_LICENSE"]
    if not real:
        return "SAFE (0)"
    sev = max(real, key=lambda x: {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}.get(x.get("severity", "INFO"), 0)).get("severity")
    return f"{sev} ({len(real)})"


def ss_label(t: str) -> str:
    p = RES / "skillshield" / f"{t}.out.txt"
    if not p.exists():
        return "N/A"
    j = json.loads(p.read_text("utf-8"))
    fs = [f for item in j.get("results", []) for f in item.get("findings", [])]
    if not fs:
        return "SAFE (0)"
    sev = max(fs, key=lambda x: {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(str(x.get("severity", "info")).lower(), 0)).get("severity", "?").upper()
    return f"{sev} ({len(fs)})"


def main() -> None:
    targets = []
    for base in [ROOT / "benchmark" / "fixtures", ROOT / "benchmark" / "benign"]:
        for child in sorted(base.iterdir()):
            if child.is_dir() and (child / "SKILL.md").exists():
                targets.append(child)

    print(f"{'TARGET':28} | {'CISCO':>10} | {'SKILLSHIELD':>12} | {'SKILLLUX':>14} | {'MS':>4}")
    print("-" * 80)
    summary = []
    for tdir in targets:
        report = scan_directory(tdir)
        (OUT / f"{tdir.name}.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        high = sum(1 for f in report["findings"] if f["severity"] == "high")
        med = sum(1 for f in report["findings"] if f["severity"] == "medium")
        info = sum(1 for f in report["findings"] if f["severity"] == "info")
        if report["level"] == "risk":
            sl = f"RISK ({high}H/{med}M)"
        elif report["level"] == "review":
            sl = f"REV ({med}M/{info}I)"
        else:
            sl = f"PASS ({info}I)"
        print(f"{tdir.name:28} | {cisco_label(tdir.name):>10} | {ss_label(tdir.name):>12} | {sl:>14} | {report['durationMs']:>3}ms")
        summary.append({
            "target": tdir.name,
            "level": report["level"],
            "high": high,
            "medium": med,
            "info": info,
            "duration_ms": report["durationMs"],
            "rules": [f["ruleId"] for f in report["findings"]],
        })
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
