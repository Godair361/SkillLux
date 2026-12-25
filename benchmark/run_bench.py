#!/usr/bin/env python3
"""Run any CLI skill scanner across benchmark/fixtures/* and benchmark/benign/*
and save raw outputs + timing metrics for reproducible M1 benchmarking.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = ROOT / "benchmark" / "fixtures"
BENIGN_DIR = ROOT / "benchmark" / "benign"
RESULTS_DIR = ROOT / "benchmark" / "results"


def collect_targets() -> list[tuple[str, str, Path]]:
    targets: list[tuple[str, str, Path]] = []
    for group, base in [("fixture", FIXTURES_DIR), ("benign", BENIGN_DIR)]:
        if not base.exists():
            continue
        for child in sorted(base.iterdir()):
            if child.is_dir() and (child / "SKILL.md").exists():
                targets.append((group, child.name, child))
    return targets


def run_tool(name: str, cmd_template: list[str]) -> None:
    out_dir = RESULTS_DIR / name
    out_dir.mkdir(parents=True, exist_ok=True)
    summary = []
    targets = collect_targets()

    print(f"[*] Running {name} across {len(targets)} targets...")
    for group, tid, path in targets:
        cmd = [tok.replace("{PATH}", str(path)).replace("{SKILL_MD}", str(path / "SKILL.md")) for tok in cmd_template]
        t0 = time.perf_counter()
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
            elapsed = round(time.perf_counter() - t0, 3)
            rc = proc.returncode
            stdout = proc.stdout
            stderr = proc.stderr
        except Exception as exc:
            elapsed = round(time.perf_counter() - t0, 3)
            rc = -1
            stdout = ""
            stderr = str(exc)

        raw_file = out_dir / f"{tid}.out.txt"
        raw_file.write_text(stdout if stdout.strip() else stderr, encoding="utf-8")
        if stderr.strip() and stdout.strip():
            (out_dir / f"{tid}.err.txt").write_text(stderr, encoding="utf-8")

        summary.append({
            "group": group,
            "target": tid,
            "returncode": rc,
            "elapsed_sec": elapsed,
            "stdout_bytes": len(stdout.encode("utf-8")),
            "stderr_bytes": len(stderr.encode("utf-8")),
        })
        print(f"  - [{group}] {tid}: rc={rc}, {elapsed}s, out={len(stdout)} chars")

    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[+] Saved results to {out_dir}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python run_bench.py <tool-name> <cmd... with {PATH} or {SKILL_MD}>")
        sys.exit(1)
    run_tool(sys.argv[1], sys.argv[2:])
