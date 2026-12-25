<p align="center">
  <img src="assets/skilllux-logo.svg" width="84" height="84" alt="SkillLux logo" />
</p>

<h1 align="center">SkillLux</h1>

<p align="center">
  <strong>Local-first preflight security report for AI Skills.</strong><br/>
  Inspect permissions, hidden instructions, and Python AST data flows before you run an unfamiliar <code>SKILL.md</code>.
</p>

<p align="center">
  <a href="./README.md">English</a> · <a href="./README.zh-CN.md">简体中文</a> · <a href="./BENCHMARK.md">Benchmark</a> · <a href="./DESIGN.md">Design Spec</a> · <a href="./LICENSE">MIT License</a>
</p>

---

## Why SkillLux?

Before installing a third-party AI Skill, most users only see a short marketing description. Existing open-source scanners are either heavy enterprise CLIs, require cloud accounts, or output jargon that is hard for non-security developers to interpret.

**SkillLux** runs **100% locally** with **zero third-party Python dependencies** and produces a calm, plain-language **6-item permission summary** — highlighting the exact lines behind any warning without executing a single line of the inspected Skill.

---

## Quick Start

Requires Python 3.10+ (standard library only — nothing to `pip install`).

- **Windows (one-click):** double-click **`Start SkillLux.bat`** in the project folder
- **Command line (Windows / macOS / Linux):**

```bash
python run_skilllux.py --open
```

This starts a local-only server bound strictly to `127.0.0.1:8765` and opens the SkillLux UI in your browser.

- **Drag & drop** a Skill folder, `SKILL.md`, or script (supports streaming scan for large files up to `64 MB`)
- **Zero uploads** — all scanning stays on your machine; inspected code is never executed
- **Optional local cross-check** — if installed on your machine, you can toggle read-only **Windows Defender** (`MpCmdRun.exe -DisableRemediation`), **SkillShield**, or **Cisco `skill-scanner`** as standalone comparison cards
- **Bilingual UI (`中 / EN`)** — auto-detects browser language with a one-click topbar toggle (covers all UI views, 15 sample cards, finding rules, extra-engine cards, and PNG card export)
- **Standalone HTML preview** — you can also open `prototype/index.html` directly (includes 15 pre-scanned real & synthetic examples)

---

## What It Checks

| Capability | Rule / Module | What it catches |
| :--- | :--- | :--- |
| **Intent vs. permission mismatch** | `SL-INTENT-001` | Skills claiming to be lightweight text/editing helpers while asking to read secrets or send outbound requests |
| **Hidden instructions** | `scanner.py` | Prompt-override phrases, multi-line HTML comments, and invisible zero-width Unicode characters (`U+200B`, etc.) |
| **Obfuscated / encoded blobs** | `scanner.py`, `SL-BIN-001` | Safe Base64 decode previews and garbled/binary-heavy payloads packed inside script files |
| **Cross-file split payloads** | `SL-FLOW-002` | Instructions split between `SKILL.md` and companion files under `scripts/` |
| **Python AST taint & obfuscation** | `skilllux/ast_audit.py` | Pure stdlib AST checks for split paths/env vars passed into network sinks (`SL-AST-EXFIL`), dynamic `exec`/`eval` (`SL-AST-EXEC`), and `__import__`/`getattr` obfuscation (`SL-AST-OBF`) |
| **Supply-chain awareness** | `scanner.py` | Lookalike/typosquat dependency names (e.g., `reqeusts`) and persistence hints (`crontab`) |
| **Large-file protection** | `SL-SIZE-001` | Incremental `256 KB` UTF-8 chunked scanning up to `64 MB` so oversized scripts do not freeze the browser |
| **Defensive-doc context** | `scanner.py` | Distinguishes security teaching docs that *mention* `~/.ssh/id_rsa` or `.env` from instructions that *read or exfiltrate* them |

---

## Open-Source Benchmark (Round 1 — Real Measurements)

We built a reproducible **28-sample corpus** under [`benchmark/`](./benchmark/):
- **12 harmless synthetic fixtures** (`T01`–`T12`) using RFC 2606 `example.invalid` and `FAKE_*` placeholders — **zero real malware**
- **16 benign controls**: 1 security teaching guide (`B01`) + **15 real GitHub Skills** (`B02`–`B16`) sourced from `anthropics/skills`, `vercel-labs/agent-skills`, and `trailofbits/skills-curated` (provenance & SHA-256 hashes recorded in [`benchmark/benign/SOURCES.json`](./benchmark/benign/SOURCES.json))

### Footprint & Setup Comparison (Windows / Python 3.13)

| Tool | Install Time | Disk Size | Scan Time / Target | Offline / Zero Login | Notes |
| :--- | :---: | :---: | :---: | :---: | :--- |
| Cisco `skill-scanner` (`2.3.4`) | `234.48s` | `595.4 MB` | `6.65–8.61s` | Yes | Strong enterprise depth; flagged `B04` `CRITICAL (6)` & `B06` `HIGH (1)` |
| SkillShield (`1.5.0`) | `11.25s` | `12.2 MB` | `0.58–0.67s` | Yes | Lightweight; caught `U+200B` in `T02`; false positive on `B01` |
| Snyk `agent-scan` (`0.7.5`) | `68.57s` | `98.5 MB` | — | **No** | Exits with code `100` without `SNYK_TOKEN` |
| PyPI `skillcheck` (`1.5.0`) | `13.71s` | `11.9 MB` | `0.24s` | Yes | Format/spec linter only — no security checks |
| **SkillLux (`v0.1.1`)** | **0s (stdlib)** | **< 2 MB** | **`1–2 ms` (fixtures) / `129 ms` (76 files)** | **Yes** | Built-in AST + intent check + optional Defender card |

### Eating Our Own Cooking: Fixing 182 → 26 False Positives

When we first ran `SkillLux v0.1` against the 15 real production Skills (`B02`–`B16`), our own scanner emitted **182 high/medium noise alerts** (wrongly blocking 4/15 real Skills). The root cause was a case-insensitive regex matching ordinary identifiers like `sort_key`, `get_soffice_env`, and `total_tokens`.

After tightening variable matching to uppercase-only, restricting cross-file elevation to real `high` subfile signals, and adding security-doc context handling in **`v0.1.1`**:
- Total H+M alerts on `B02`–`B16`: **`182 → 26` (−85.7%)**
- High-risk false blocks on `B02`–`B16`: **`4/15 → 0/15`**
- False positives added by `skilllux/ast_audit.py` across `B01`–`B16`: **`0`**

Full per-sample matrices and methodology live in [`BENCHMARK.md`](./BENCHMARK.md).

---

## Honest Limitations (v0.1)

SkillLux is a **preflight triage tool**, not a full antivirus engine or sandbox:
- **No dynamic sandbox execution** — it does not run untrusted Skills inside a VM/container to observe runtime syscalls.
- **No binary reverse engineering** — packed or encrypted binaries trigger a high-risk warning (`SL-BIN-001`) instead of being decompiled.
- **Python AST only (for now)** — structural taint analysis currently covers Python scripts; JS/TS and Bash AST checks are planned next.
- **Synthetic fixtures ≠ real malware recall** — passing `T01`–`T12` verifies regression behavior, not detection rate against real-world zero-day malware.

If you encounter a false positive or a clever bypass, please open an Issue so we can add a harmless regression fixture to the benchmark.

---

## Safety & Privacy Guarantee

- Binds strictly to `127.0.0.1` — no external telemetry or uploads.
- Never executes inspected Skill files.
- Optional Windows Defender cross-check always passes `-DisableRemediation` (read-only; never deletes or quarantines your files).
- All fixtures in `benchmark/fixtures/` are 100% harmless synthetic plain-text/code samples.

---

## Project Structure

```text
skilllux/
  scanner.py       # Pure-stdlib core engine (rules, chunked scan, optional engines)
  ast_audit.py     # Pure-stdlib Python AST taint & obfuscation analyzer
  server.py        # Local-only HTTP server (127.0.0.1)
prototype/
  index.html       # Self-contained Swiss-editorial bilingual UI (中 / EN)
benchmark/
  fixtures/        # 12 harmless synthetic fixtures (T01–T12)
  benign/          # B01 defense guide + 15 real GitHub Skills (SOURCES.json)
  results/         # Raw JSON outputs and logs from Round 1 evaluation
assets/
  skilllux-logo.svg
run_skilllux.py    # One-command launcher
```

---

## License

Released under the [MIT License](./LICENSE).
