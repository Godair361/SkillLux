#!/usr/bin/env python3
"""Stress-test SkillLux Core, SkillShield, and Cisco skill-scanner on B02-B16 (15 real GitHub skills)."""
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from skilllux.scanner import scan_directory

BENIGN = ROOT / "benchmark" / "benign"
OUT = ROOT / "benchmark" / "results" / "real-benign"
OUT.mkdir(parents=True, exist_ok=True)

SS_EXE = ROOT / ".venv-skillshield" / "Scripts" / "skillshield.exe"
CISCO_EXE = ROOT / ".venv-bench" / "Scripts" / "skill-scanner.exe"

targets = sorted(p for p in BENIGN.iterdir() if p.is_dir() and p.name.startswith("B") and p.name != "B01-xss-defense-guide")

print(f"[*] Stress-testing {len(targets)} real GitHub skills across SkillLux / SkillShield / Cisco...")
rows = []
for tdir in targets:
    # 1. SkillLux
    sl = scan_directory(tdir)
    sl_high = sum(1 for f in sl["findings"] if f["severity"] == "high")
    sl_med = sum(1 for f in sl["findings"] if f["severity"] == "medium")
    sl_rules = sorted({f["ruleId"] for f in sl["findings"] if f["severity"] in {"high", "medium"}})

    # 2. SkillShield
    t0 = time.perf_counter()
    ss_proc = subprocess.run([str(SS_EXE), "scan", str(tdir), "--format", "json"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    ss_ms = round((time.perf_counter() - t0) * 1000)
    ss_sev = "ERR"
    ss_n = 0
    ss_rules = []
    try:
        ss_j = json.loads(ss_proc.stdout)
        ss_fs = [f for item in ss_j.get("results", []) for f in item.get("findings", [])]
        ss_n = len(ss_fs)
        ss_rules = sorted({f.get("id", "?") for f in ss_fs})
        if not ss_fs:
            ss_sev = "SAFE"
        else:
            rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
            ss_sev = max(ss_fs, key=lambda x: rank.get(str(x.get("severity", "info")).lower(), 0)).get("severity", "?").upper()
    except Exception:
        pass

    # 3. Cisco (default static)
    t0 = time.perf_counter()
    cc_proc = subprocess.run([str(CISCO_EXE), "scan", str(tdir), "--format", "json"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90)
    cc_ms = round((time.perf_counter() - t0) * 1000)
    cc_sev = "ERR"
    cc_n = 0
    cc_rules = []
    try:
        cc_j = json.loads(cc_proc.stdout)
        cc_fs = [f for f in cc_j.get("findings", []) if f.get("rule_id") != "MANIFEST_MISSING_LICENSE"]
        cc_n = len(cc_fs)
        cc_rules = sorted({f.get("rule_id", "?") for f in cc_fs})
        if not cc_fs:
            cc_sev = "SAFE"
        else:
            rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
            cc_sev = max(cc_fs, key=lambda x: rank.get(str(x.get("severity", "INFO")).upper(), 0)).get("severity", "?").upper()
    except Exception:
        pass

    row = {
        "id": tdir.name,
        "files": sl["filesCount"],
        "skilllux": {"level": sl["level"], "high": sl_high, "med": sl_med, "ms": sl["durationMs"], "rules": sl_rules},
        "skillshield": {"sev": ss_sev, "count": ss_n, "ms": ss_ms, "rules": ss_rules},
        "cisco": {"sev": cc_sev, "count": cc_n, "ms": cc_ms, "rules": cc_rules},
    }
    rows.append(row)
    print(
        f"  {tdir.name:38} | f={sl['filesCount']:2} "
        f"| SL={sl['level'].upper():6}({sl_high}H/{sl_med}M,{sl['durationMs']:3}ms) "
        f"| SS={ss_sev:8}({ss_n:2},{ss_ms:4}ms) "
        f"| CC={cc_sev:8}({cc_n:2},{cc_ms:5}ms)"
    )

(OUT / "summary.json").write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
print(f"\n[+] Saved real-benign stress-test summary to {OUT / 'summary.json'}")
