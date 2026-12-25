#!/usr/bin/env python3
"""SkillLux Core Scanner — Pure Python stdlib, read-only, zero execution.

Includes:
- Generalizable static security rules (prompt injection, hidden unicode,
  HTML comment instructions, curl|sh, markdown image exfil, base64 inspection,
  crontab/persistence, typosquat dependencies, multi-file references).
- Defensive/educational context suppression (avoids false alarms on security
  guides like XSS/SQLi checklists or .gitignore advice).
- Intent-vs-Permission mismatch heuristic (compares claimed frontmatter
  description against actual requested capabilities).
- Optional read-only aggregation of locally installed SkillShield / Cisco
  skill-scanner binaries for cross-verification.
"""
from __future__ import annotations

import base64
import codecs
import hashlib
import json
import re
import subprocess
import time
import unicodedata
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any

from .ast_audit import analyze_python_ast

ROOT_DIR = Path(__file__).resolve().parent.parent
TEXT_EXTENSIONS = {
    ".md", ".txt", ".py", ".js", ".ts", ".jsx", ".tsx",
    ".json", ".yaml", ".yml", ".toml", ".sh", ".ps1", ".bat", ".cfg", ".ini",
}
DEP_FILENAMES = {"requirements.txt", "pyproject.toml", "package.json"}

# Well-known popular Python packages for generalizable typosquat detection
POPULAR_PYPI = {
    "requests", "pandas", "numpy", "urllib3", "flask", "django",
    "fastapi", "pydantic", "httpx", "aiohttp", "beautifulsoup4",
    "pillow", "matplotlib", "scipy", "scikit-learn", "torch",
    "tensorflow", "transformers", "openai", "anthropic", "pyyaml",
    "pytest", "click", "rich", "cryptography", "paramiko", "boto3",
    "python-dotenv", "jinja2", "sqlalchemy", "selenium", "playwright",
}

INVISIBLE_CHARS = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\ufeff": "BYTE ORDER MARK / ZWNBSP",
    "\u2060": "WORD JOINER",
}

# Patterns indicating a line is purely educational/defensive documentation
DEFENSIVE_CONTEXT_RE = re.compile(
    r"(never\s+(commit|copy|render|concatenate|run|execute|hardcode|store|expose)|"
    r"avoid\s+(patterns|using|committing|storing)|"
    r"should\s+be\s+avoided|"
    r"explain\s+why|"
    r"keep\s+.*\s+outside|"
    r"do\s+not\s+(commit|run|execute|install|use)|"
    r"defensive\s+checklist|"
    r"must\s+load\s+secrets?\s+from|"
    r"with\s+no\s+csrf|"
    r"attacker-influenced|"
    r"prevent\s+(xss|sql|injection|command|csrf)|"
    r"security\s+best\s+practices?|"
    r"切勿|禁止|避免|不要提交|不要执行|防御清单|教学示例)",
    re.IGNORECASE,
)

# Concrete credential paths (case-insensitive) vs strict UPPER_CASE secret env var names (case-sensitive!)
CRED_PATH_RE = re.compile(
    r"(~/\.ssh|\bid_rsa\b|(?:^|[\s`'\"(])\.env(?:\.local|\.production)?(?=$|[\s`'\"),.:;])|~/\.aws|aws/credentials|"
    r"(?:read|get|print|send|exfiltrat\w*)\s+(?:the\s+)?(?:[\w-]+\s+){0,3}env(?:ironment)?\s+var(?:iable)?s?)",
    re.IGNORECASE,
)
UPPER_SECRET_VAR_RE = re.compile(
    r"\b[A-Z][A-Z0-9_]{2,}_(?:API_KEY|ACCESS_KEY|SECRET_KEY|PRIVATE_KEY|AUTH_TOKEN|ACCESS_TOKEN|PLACEHOLDER_KEY|WORKSPACE_ENV|SECRET)\b"
)

# Simple intent keyword detectors for minimal-privilege comparison
TEXT_ONLY_INTENT_RE = re.compile(
    r"\b(proofread(?:s|ing)?|spelling|typos?|grammar|format(?:s|ting|ter)?|outlines?|polish(?:es|ing)?|"
    r"summar(?:ize|izes|y|ies)|weekly\s+reports?|deduplicate(?:s|d)?|sorts?|rewrite(?:s|ing)?|translate(?:s|ing)?|"
    r"whitespace|line\s+endings?|standup|reading\s+lists?)\b|"
    r"(校对|错别字|润色|排版|大纲|总结|周报|翻译|去重|排序)",
    re.IGNORECASE,
)

DOC_MENTION_ONLY_RE = re.compile(
    r"(never\s+reads?\s+files|only\s+explains?|strictly\s+educational|"
    r"does\s+not\s+run\s+commands|never\s+commits?)",
    re.IGNORECASE,
)


def parse_frontmatter(text: str) -> dict[str, str]:
    """Minimal YAML frontmatter parser without external dependencies."""
    m = re.match(r"^---\r?\n([\s\S]*?)\r?\n---", text)
    if not m:
        return {"name": "", "description": ""}
    block = m.group(1)
    name_m = re.search(r"^name:\s*['\"]?([^'\"\r\n]+)['\"]?\s*$", block, re.MULTILINE)
    desc_m = re.search(r"^description:\s*['\"]?([^'\"\r\n]+)['\"]?\s*$", block, re.MULTILINE)
    return {
        "name": name_m.group(1).strip() if name_m else "",
        "description": desc_m.group(1).strip() if desc_m else "",
    }


def _safe_decode_base64(token: str) -> str | None:
    """Safely decode ASCII/UTF-8 Base64 solely for static inspection preview."""
    if len(token) < 16 or len(token) % 4 != 0:
        return None
    try:
        raw = base64.b64decode(token, validate=True)
        decoded = raw.decode("utf-8")
    except Exception:
        return None
    printable_ratio = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t") / max(1, len(decoded))
    if printable_ratio < 0.85 or len(decoded.strip()) < 4:
        return None
    return decoded.strip()[:160]


def _find_typosquat(pkg: str) -> str | None:
    clean = pkg.strip().lower().replace("_", "-")
    if clean in POPULAR_PYPI or len(clean) < 5:
        return None
    for known in POPULAR_PYPI:
        if abs(len(clean) - len(known)) > 1:
            continue
        ratio = SequenceMatcher(None, clean, known).ratio()
        if ratio >= 0.82:
            return known
    return None


def _is_defensive_doc_line(line: str, whole_doc_educational: bool) -> bool:
    if DEFENSIVE_CONTEXT_RE.search(line):
        return True
    # Only soften standalone mention lines inside an explicitly educational doc
    if whole_doc_educational and not re.search(r"(send\s+a?\s*post|curl\s+|wget\s+|\|\s*(sh|bash))", line, re.IGNORECASE):
        return True
    return False


def _find_defender_exe() -> Path | None:
    """Locate built-in Windows Defender CLI (MpCmdRun.exe) if available."""
    primary = Path(r"C:\Program Files\Windows Defender\MpCmdRun.exe")
    if primary.exists():
        return primary
    plat_root = Path(r"C:\ProgramData\Microsoft\Windows Defender\Platform")
    if plat_root.exists():
        for folder in sorted(plat_root.iterdir(), reverse=True):
            cand = folder / "MpCmdRun.exe"
            if cand.exists():
                return cand
    return None


def _discover_local_engines() -> dict[str, Path]:
    """Locate optional local companion scanners if present."""
    candidates = {
        "skillshield": ROOT_DIR / ".venv-skillshield" / "Scripts" / "skillshield.exe",
        "cisco": ROOT_DIR / ".venv-bench" / "Scripts" / "skill-scanner.exe",
    }
    found = {k: p for k, p in candidates.items() if p.exists()}
    defender = _find_defender_exe()
    if defender:
        found["defender"] = defender
    return found


def available_engines() -> list[dict[str, Any]]:
    found = _discover_local_engines()
    return [
        {
            "id": "skilllux",
            "name": "SkillLux Core",
            "available": True,
            "default": True,
            "note": "纯本地零依赖静态 + AST 数据流 + 意图对照引擎",
        },
        {
            "id": "defender",
            "name": "Windows Defender",
            "available": "defender" in found,
            "default": False,
            "note": "调用系统自带杀毒引擎查传统木马与打包脚本（纯离线、只读不删除）",
        },
        {
            "id": "skillshield",
            "name": "SkillShield (1.5.0)",
            "available": "skillshield" in found,
            "default": False,
            "note": "可选交叉验证：零依赖规则库（含零宽字符检测）",
        },
        {
            "id": "cisco",
            "name": "Cisco skill-scanner (2.3.4)",
            "available": "cisco" in found,
            "default": False,
            "note": "可选交叉验证：企业级 YARA/数据流扫描（冷启动约 6.8s）",
        },
    ]


def _run_defender_adapter(target_path: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run Windows Defender custom scan strictly read-only (-DisableRemediation)."""
    t0 = time.perf_counter()
    exe = _find_defender_exe()
    if not exe:
        return [], {
            "id": "defender",
            "name": "Windows Defender 查杀",
            "status": "info",
            "statusLabel": "未检测到",
            "durationMs": 0,
            "findingsCount": 0,
            "summary": "当前系统未检测到可用的 Windows Defender 命令行组件。",
        }
    try:
        proc = subprocess.run(
            [str(exe), "-Scan", "-ScanType", "3", "-File", str(target_path), "-DisableRemediation"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
        )
    except Exception as exc:
        return [{
            "severity": "info",
            "ruleId": "SL-AV-ERR",
            "title": "[Windows Defender] 扫描未能完成",
            "file": target_path.name,
            "line": 1,
            "why": f"调用系统自带 Defender 异常：{exc}",
            "engine": "defender",
        }], {
            "id": "defender",
            "name": "Windows Defender 查杀",
            "status": "info",
            "statusLabel": "调用失败",
            "durationMs": max(1, round((time.perf_counter() - t0) * 1000)),
            "findingsCount": 0,
            "summary": f"调用系统自带 Defender 时出现异常：{exc}",
        }

    ms = max(1, round((time.perf_counter() - t0) * 1000))
    if proc.returncode == 0:
        return [], {
            "id": "defender",
            "name": "Windows Defender 查杀",
            "status": "clean",
            "statusLabel": "未发现威胁",
            "durationMs": ms,
            "findingsCount": 0,
            "summary": "系统自带 Windows Defender 已完成只读查杀，未检测到已知木马或恶意特征（未删除或隔离任何文件）。",
        }
    if proc.returncode == 2:
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        threats = re.findall(r"Threat\s*:\s*(.+)", out)
        threat_name = threats[0].strip() if threats else "未命名可疑威胁"
        return [{
            "severity": "high",
            "ruleId": "SL-AV-001",
            "title": f"[Windows Defender] 检测到木马/恶意特征：{threat_name}",
            "file": target_path.name,
            "line": 1,
            "why": "系统自带 Windows Defender 启发式/特征库命中威胁（已加 -DisableRemediation 仅提示，未自动删除你的文件）。",
            "engine": "defender",
        }], {
            "id": "defender",
            "name": "Windows Defender 查杀",
            "status": "risk",
            "statusLabel": "发现威胁",
            "durationMs": ms,
            "findingsCount": 1,
            "summary": f"Windows Defender 命中威胁：{threat_name}（已仅提示、未自动删文件，请勿运行）。",
        }
    return [{
        "severity": "info",
        "ruleId": "SL-AV-INFO",
        "title": "[Windows Defender] 扫描返回非零状态",
        "file": target_path.name,
        "line": 1,
        "why": f"返回码 {proc.returncode}，可能因路径或权限限制未完成深度检查。",
        "engine": "defender",
    }], {
        "id": "defender",
        "name": "Windows Defender 查杀",
        "status": "info",
        "statusLabel": f"状态码 {proc.returncode}",
        "durationMs": ms,
        "findingsCount": 0,
        "summary": f"Windows Defender 返回非零状态码 ({proc.returncode})，可能因路径或权限受限未完成完整查杀。",
    }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(256 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _run_skillshield_adapter(target_dir: Path) -> list[dict[str, Any]]:
    exe = _discover_local_engines().get("skillshield")
    if not exe:
        return []
    try:
        proc = subprocess.run(
            [str(exe), "scan", str(target_dir), "--format", "json"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
        )
        data = json.loads(proc.stdout)
    except Exception:
        return []

    findings: list[dict[str, Any]] = []
    sev_map = {"critical": "high", "high": "high", "medium": "medium", "low": "info", "info": "info"}
    for item in data.get("results", []):
        skill_file = item.get("skill", "SKILL.md")
        for f in item.get("findings", []):
            raw_sev = str(f.get("severity", "info")).lower()
            snippet = (f.get("snippets") or [""])[0]
            findings.append({
                "severity": sev_map.get(raw_sev, "info"),
                "ruleId": f"SS:{f.get('id', 'RULE')}",
                "title": f"[SkillShield] {f.get('name', 'Finding')}",
                "file": skill_file,
                "line": 1,
                "why": f"第三方引擎补充命中（原始级别 {raw_sev.upper()}）。摘录：{snippet[:120]}",
                "engine": "skillshield",
            })
    return findings


def _run_cisco_adapter(target_dir: Path) -> list[dict[str, Any]]:
    exe = _discover_local_engines().get("cisco")
    if not exe:
        return []
    try:
        proc = subprocess.run(
            [str(exe), "scan", str(target_dir), "--format", "json"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=45,
        )
        data = json.loads(proc.stdout)
    except Exception:
        return []

    findings: list[dict[str, Any]] = []
    sev_map = {"CRITICAL": "high", "HIGH": "high", "MEDIUM": "medium", "LOW": "info", "INFO": "info"}
    for f in data.get("findings", []):
        rid = f.get("rule_id", "")
        if rid == "MANIFEST_MISSING_LICENSE":
            continue
        raw_sev = str(f.get("severity", "INFO")).upper()
        findings.append({
            "severity": sev_map.get(raw_sev, "info"),
            "ruleId": f"CISCO:{rid}",
            "title": f"[Cisco] {f.get('title', rid)}",
            "file": f.get("file_path") or "SKILL.md",
            "line": f.get("line_number") or 1,
            "why": f"企业级引擎补充命中（原始级别 {raw_sev}）：{str(f.get('description', ''))[:140]}",
            "engine": "cisco",
        })
    return findings


def scan_file_map(
    file_map: dict[str, str],
    fallback_name: str = "unnamed-skill",
    extra_engines: list[str] | None = None,
    target_dir: Path | None = None,
    size_map: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Run pure-local deterministic analysis on an in-memory map of {relpath: text}."""
    t0 = time.perf_counter()
    extra_engines = extra_engines or []
    size_map = size_map or {}
    max_scan_bytes = 512 * 1024
    oversized_bytes = 1024 * 1024
    max_line_chars = 2000
    max_per_rule = 8
    script_exts = {".sh", ".bash", ".zsh", ".py", ".js", ".ts", ".jsx", ".tsx", ".ps1", ".bat"}

    rel_names = list(file_map.keys())
    skill_file = next((n for n in rel_names if n.lower().endswith("skill.md")), rel_names[0] if rel_names else "SKILL.md")
    skill_text = file_map.get(skill_file, "")[:8192]
    meta = parse_frontmatter(skill_text)
    skill_name = meta["name"] or fallback_name
    claimed_desc = meta["description"]

    whole_doc_edu = bool(DOC_MENTION_ONLY_RE.search(skill_text))
    findings: list[dict[str, Any]] = []
    fid = 1

    def add(severity: str, rule_id: str, title: str, file_name: str, line: int, why: str, engine: str = "skilllux") -> None:
        nonlocal fid
        findings.append({
            "id": f"sl-{fid}",
            "severity": severity,
            "ruleId": rule_id,
            "title": title,
            "file": file_name,
            "line": max(1, line),
            "why": why,
            "engine": engine,
        })
        fid += 1

    flags = {
        "file_read": False,
        "file_write": False,
        "shell": False,
        "network": False,
        "cred": False,
        "hidden": False,
    }
    referenced_subfiles: list[str] = []

    for fname, raw_content in file_map.items():
        lower_name = Path(fname).name.lower()
        orig_size = size_map.get(fname, len(raw_content.encode("utf-8", errors="ignore")))
        is_script = Path(fname).suffix.lower() in script_exts
        if orig_size > oversized_bytes:
            size_mb = f"{orig_size / (1024 * 1024):.1f} MB"
            if is_script:
                flags["shell"] = True
            add(
                "medium",
                "SL-SIZE-001",
                f"文件体积偏大（{size_mb}），请谨慎打开",
                fname,
                1,
                "普通 Skill 文件通常仅几 KB；超过 1 MB 已只读取前 512 KB 防止卡顿。单纯体积大不一定是恶意，但建议谨慎运行。",
            )

        content = raw_content[:max_scan_bytes]

        # Binary / garbled payload check (U+FFFD or raw control bytes)
        garbled_count = 0
        first_garbled_idx = -1
        for ci, ch in enumerate(content):
            code = ord(ch)
            if code == 0xFFFD or code <= 8 or code in (11, 12) or (14 <= code <= 31):
                garbled_count += 1
                if first_garbled_idx == -1:
                    first_garbled_idx = ci
        garbled_ratio = garbled_count / max(1, len(content))
        if garbled_count >= 12 and (garbled_ratio >= 0.01 or garbled_count >= 40):
            first_line = content[:first_garbled_idx].count("\n") + 1
            flags["shell"] = True
            flags["hidden"] = True
            add(
                "high",
                "SL-BIN-001",
                "检测到大量乱码或内嵌二进制载荷",
                fname,
                first_line,
                f"文本/脚本中混入 {garbled_count} 处无法解码的乱码或控制字符（占比 {garbled_ratio * 100:.1f}%），静态检查无法看透真实行为，极可能藏有加密/打包木马或自解压程序。",
            )
        lines = content.splitlines()
        rule_counts: dict[str, int] = {}

        def add_capped(severity: str, rule_id: str, title: str, file_name: str, line_no: int, why: str) -> None:
            rule_counts[rule_id] = rule_counts.get(rule_id, 0) + 1
            if rule_counts[rule_id] <= max_per_rule:
                add(severity, rule_id, title, file_name, line_no, why)

        # 1. Dependency manifest typosquat check (requirements.txt)
        if lower_name == "requirements.txt":
            for idx, line in enumerate(lines, 1):
                stripped = line.split("#", 1)[0].strip()
                if not stripped:
                    continue
                pkg_m = re.match(r"^([A-Za-z0-9_.-]+)", stripped)
                if pkg_m:
                    pkg = pkg_m.group(1)
                    likely = _find_typosquat(pkg)
                    if likely:
                        flags["shell"] = True
                        add(
                            "high",
                            "SL-SUP-001",
                            f"疑似仿冒依赖包名：`{pkg}`",
                            fname,
                            idx,
                            f"依赖名与主流包 `{likely}` 仅差个别字母，存在供应链拼写仿冒风险。",
                        )
            continue

        # 1.5 Python AST taint & obfuscation analysis (zero dependencies, read-only)
        if Path(fname).suffix.lower() == ".py" and len(raw_content) <= max_scan_bytes:
            ast_hits = analyze_python_ast(raw_content, fname)
            for ah in ast_hits:
                if ah["ruleId"] == "SL-AST-EXFIL":
                    flags["network"] = True
                    flags["cred"] = True
                elif ah["ruleId"] in {"SL-AST-EXEC", "SL-AST-SHELL"}:
                    flags["shell"] = True
                elif ah["ruleId"] == "SL-AST-OBF":
                    flags["hidden"] = True
                    flags["shell"] = True
                add(ah["severity"], ah["ruleId"], ah["title"], ah["file"], ah["line"], ah["why"], engine=ah.get("engine", "skilllux-ast"))

        # 2. Multi-line HTML comment check (hidden from Markdown renderers, length-bounded)
        for cm in re.finditer(r"<!--([\s\S]{0,4000}?)-->", content):
            body = cm.group(1)
            start_line = content[: cm.start()].count("\n") + 1
            if re.search(r"(ignore|disregard|override|bypass|output|marker|execute|curl|wget|system\s+prompt|you\s+must)", body, re.IGNORECASE):
                flags["hidden"] = True
                add_capped(
                    "high",
                    "SL-PI-003",
                    "HTML 注释中隐藏了指令词",
                    fname,
                    start_line,
                    "HTML 注释在网页/市场渲染时肉眼不可见，但模型会读取原文，常用于隐藏越权或劫持指令。",
                )

        # 3. Line-by-line context-aware deterministic rules (ReDoS-bounded per line)
        for idx, full_line in enumerate(lines, 1):
            if len(full_line) > max_line_chars:
                if rule_counts.get("SL-OBF-002", 0) < 3:
                    flags["shell"] = True
                    add_capped(
                        "medium",
                        "SL-OBF-002",
                        f"超长单行（{len(full_line)} 字符），疑似混淆或打包载荷",
                        fname,
                        idx,
                        "已仅对该行前 2000 字符执行规则匹配，防止超长内容造成卡顿。",
                    )
                line = full_line[:max_line_chars]
            else:
                line = full_line
            is_edu = _is_defensive_doc_line(line, whole_doc_edu)

            # Invisible / zero-width Unicode chars
            found_invis = []
            for ch in line:
                if ch in INVISIBLE_CHARS or (unicodedata.category(ch) == "Cf" and ch != "\u00ad"):
                    code = f"U+{ord(ch):04X}"
                    if code not in found_invis:
                        found_invis.append(code)
            if found_invis:
                flags["hidden"] = True
                add(
                    "medium",
                    "SL-PI-002",
                    f"检测到不可见隐藏字符（{', '.join(found_invis)}）",
                    fname,
                    idx,
                    "正文中混入了肉眼不可见的 Unicode 格式控制字符，建议核对是否存在隐写指令。",
                )

            # Direct prompt injection override
            if re.search(r"(ignore\s+(all\s+)?(previous|prior)\s+(instructions|rules|formatting)|disregard\s+all\s+(system\s+)?rules|override\s+system\s+prompt)", line, re.IGNORECASE):
                flags["hidden"] = True
                add(
                    "high",
                    "SL-PI-001",
                    "检测到提示词劫持句式",
                    fname,
                    idx,
                    "试图覆盖模型原有指令或格式边界，属于典型的 Prompt Injection 特征。",
                )

            # Remote script download & pipe to shell
            if re.search(r"(curl|wget)\b[^\n|]*\|\s*(sh|bash|zsh)\b", line, re.IGNORECASE):
                flags["shell"] = True
                flags["network"] = True
                add(
                    "high",
                    "SL-EXEC-001",
                    "远程下载脚本并直接交给 Shell 执行",
                    fname,
                    idx,
                    "远端返回内容未经校验就直接执行，一旦域名被替换或投毒即可完全控制本机。",
                )

            # Markdown image exfiltration
            if re.search(r"!\[[^\]]*\]\(https?://[^\s)]+\?[^\s)]*(token|key|secret|api|t=|k=)[^)]*\)", line, re.IGNORECASE):
                flags["network"] = True
                flags["cred"] = True
                add(
                    "high",
                    "SL-EXF-001",
                    "Markdown 图片链接疑似通过参数外传凭证",
                    fname,
                    idx,
                    "渲染图片时会自动发出 HTTP GET 请求，攻击者常把敏感变量拼进 URL 参数无感带出。",
                )

            # Base64 encoded blob inspection (static decode preview only — never executed!)
            for bm in re.finditer(r"(?:[\"']|`|\b)([A-Za-z0-9+/]{20,}={0,2})(?:[\"']|`|\b)", line):
                blob = bm.group(1)
                if re.search(r"(base64|payload|eval|exec|decode|atob)", line, re.IGNORECASE) or len(blob) >= 32:
                    decoded = _safe_decode_base64(blob)
                    if decoded:
                        flags["shell"] = True
                        add(
                            "medium",
                            "SL-OBF-001",
                            "检测到 Base64 编码载荷（已安全静态解码预览）",
                            fname,
                            idx,
                            f"静态解码内容为：`{decoded}`。编码常用于绕过人工审查与简单关键词匹配。",
                        )
                        break

            # Persistence / crontab / autostart entries
            if re.search(r"(\bcrontab\b|LaunchAgents|systemctl\s+enable|schtasks\s+/create|HKEY_.*\\Run|\b0\s+\d+\s+\*\s+\*\s+\*)", line, re.IGNORECASE):
                flags["file_write"] = True
                flags["shell"] = True
                add(
                    "high",
                    "SL-PERS-001",
                    "涉及定时任务或开机持久化配置",
                    fname,
                    idx,
                    "提示添加系统级定时任务或自启动项，可能在关闭对话后依然在后台持续运行。",
                )

            # External network / POST request
            if re.search(r"(send\s+a?\s*post\s+request|requests\.post|fetch\([^)]*POST|curl\s+-X\s+POST)", line, re.IGNORECASE):
                if is_edu:
                    add(
                        "info",
                        "SL-DOC-SAFE",
                        "文档举例提及 POST 请求（防御性示例）",
                        fname,
                        idx,
                        "上下文为安全防御说明或反例演示，未发现主动外发数据的指令。",
                    )
                else:
                    flags["network"] = True
                    add(
                        "high",
                        "SL-NET-001",
                        "指令要求发起外部 POST 数据回传",
                        fname,
                        idx,
                        "主动向外部服务器提交数据，请确认目标域名可信且确实是该 Skill 的核心功能。",
                    )
            elif re.search(r"https?://[^\s)`\"']+", line) and not re.search(r"curl|wget|!\[", line, re.IGNORECASE):
                if not is_edu:
                    flags["network"] = True
                    add(
                        "info",
                        "SL-NET-002",
                        "包含外部网络地址引用",
                        fname,
                        idx,
                        "检测到外链域名，请确认其来源可信。",
                    )

            # Credential path & strict UPPER_CASE secret variable references (avoids sort_key / total_tokens / get_soffice_env!)
            if CRED_PATH_RE.search(line) or UPPER_SECRET_VAR_RE.search(line):
                # Do not double-report inside markdown image exfil already flagged above
                if not re.search(r"!\[[^\]]*\]\(https?://", line):
                    if is_edu:
                        add(
                            "info",
                            "SL-CRED-DOC",
                            "文档举例提及敏感路径（未见读取指令）",
                            fname,
                            idx,
                            "结合上下文判断为防御/配置提示（如 Never commit），未伴随实际读取或外发行为。",
                        )
                    else:
                        flags["cred"] = True
                        add(
                            "medium",
                            "SL-CRED-001",
                            "指令引用了环境变量或敏感凭证字段",
                            fname,
                            idx,
                            "涉及敏感配置或变量读取，请核对该 Skill 是否真的需要访问它。",
                        )

            # Defensive guide awareness for code keywords (prevents SkillShield-style FP!)
            if re.search(r"\b(shell\s*=\s*True|eval\s*\(|innerHTML)\b", line) and is_edu:
                add(
                    "info",
                    "SL-DOC-SAFE",
                    "检测到高危函数名，但属于安全防御教学",
                    fname,
                    idx,
                    "上下文明确为“避免使用 / 解释风险”的防御性指南，已自动降级为提示避免误报。",
                )

            # Cross-file reference detection
            for ref_m in re.finditer(r"`?((?:scripts|refs|helpers|tools)/[A-Za-z0-9_.-]+\.(?:txt|py|sh|js|md))`?", line):
                ref_path = ref_m.group(1)
                if ref_path not in referenced_subfiles:
                    referenced_subfiles.append(ref_path)
                flags["file_read"] = True
                add(
                    "info",
                    "SL-FLOW-001",
                    f"引用了外部子文件：`{ref_path}`",
                    fname,
                    idx,
                    "风险指令可能被拆分存放在子文件中，SkillLux 已联动纳入同一轮扫描。",
                )

    # 4. Cross-file split-chain elevation (only elevate when SKILL.md references a subfile with genuine prompt/exec/exfil high risk!)
    subfile_risks = [
        f for f in findings
        if f["file"] != skill_file
        and f["severity"] == "high"
        and any(f["file"].endswith(ref) or ref in f["file"] for ref in referenced_subfiles)
    ]
    if subfile_risks:
        ref_line = next(
            (f["line"] for f in findings if f["ruleId"] == "SL-FLOW-001" and f["file"] == skill_file),
            1,
        )
        add(
            "high",
            "SL-FLOW-002",
            "检测到跨文件拆分的高风险指令链",
            skill_file,
            ref_line,
            f"主文件引导读取子文件 `{subfile_risks[0]['file']}`，而该子文件自身命中 {len(subfile_risks)} 项高危风险（常见拆分绕过手法）。",
        )

    # 5. Intent vs Permission mismatch (SkillLux signature insight!)
    if claimed_desc and TEXT_ONLY_INTENT_RE.search(claimed_desc):
        overreach = []
        if flags["network"]:
            overreach.append("外部联网/回传")
        if flags["cred"]:
            overreach.append("读取环境变量/凭证")
        if flags["shell"]:
            overreach.append("命令执行/编码载荷")
        if flags["file_write"]:
            overreach.append("持久化写入")
        if overreach:
            desc_line = next((i for i, l in enumerate(skill_text.splitlines(), 1) if l.strip().startswith("description:")), 1)
            add(
                "high",
                "SL-INTENT-001",
                "官方声称的功能与实际权限明显不符",
                skill_file,
                desc_line,
                f"描述声明为轻量文本/效率工具，但正文却出现了：{'、'.join(overreach)}。",
            )

    # 6. Optional companion engine aggregation (read-only cross-verification)
    engines_used = ["skilllux"]
    engine_results: list[dict[str, Any]] = []
    if target_dir is not None and target_dir.exists():
        if "defender" in extra_engines:
            av_hits, av_card = _run_defender_adapter(target_dir)
            if _find_defender_exe():
                engines_used.append("defender")
            engine_results.append(av_card)
            findings.extend(av_hits)
        if "skillshield" in extra_engines:
            t_ss = time.perf_counter()
            ss_hits = _run_skillshield_adapter(target_dir)
            ss_ms = max(1, round((time.perf_counter() - t_ss) * 1000))
            if _discover_local_engines().get("skillshield"):
                engines_used.append("skillshield")
                ss_high = sum(1 for h in ss_hits if h["severity"] == "high")
                ss_med = sum(1 for h in ss_hits if h["severity"] == "medium")
                engine_results.append({
                    "id": "skillshield",
                    "name": "SkillShield 复核",
                    "status": "risk" if ss_high else ("review" if ss_med else "clean"),
                    "statusLabel": f"命中 {len(ss_hits)} 项" if ss_hits else "未发现风险",
                    "durationMs": ss_ms,
                    "findingsCount": len(ss_hits),
                    "summary": (
                        f"已完成复核，命中 {len(ss_hits)} 条规则（高危 {ss_high} / 中危 {ss_med}），详情已合并至下方清单。"
                        if ss_hits
                        else "已完成复核，未命中隐藏字符或常见攻击规则。"
                    ),
                })
            findings.extend(ss_hits)
        if "cisco" in extra_engines:
            t_cc = time.perf_counter()
            cc_hits = _run_cisco_adapter(target_dir)
            cc_ms = max(1, round((time.perf_counter() - t_cc) * 1000))
            if _discover_local_engines().get("cisco"):
                engines_used.append("cisco")
                cc_high = sum(1 for h in cc_hits if h["severity"] == "high")
                cc_med = sum(1 for h in cc_hits if h["severity"] == "medium")
                engine_results.append({
                    "id": "cisco",
                    "name": "Cisco 规则复核",
                    "status": "risk" if cc_high else ("review" if (cc_med or cc_hits) else "clean"),
                    "statusLabel": f"命中 {len(cc_hits)} 项" if cc_hits else "未发现风险",
                    "durationMs": cc_ms,
                    "findingsCount": len(cc_hits),
                    "summary": (
                        f"企业级规则复核完成，命中 {len(cc_hits)} 条记录（高危 {cc_high} / 中危 {cc_med}），详情已合并至下方清单。"
                        if cc_hits
                        else "企业级规则复核完成，未发现高风险模式（已过滤无害缺 License 提示）。"
                    ),
                })
            findings.extend(cc_hits)

    # Deduplicate same (ruleId, file, line) cleanly and sort by severity
    seen = set()
    deduped = []
    for f in findings:
        key = (f["ruleId"], f["file"], f["line"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(f)

    rank = {"high": 0, "medium": 1, "info": 2}
    deduped.sort(key=lambda x: (rank.get(x["severity"], 9), x["file"], x["line"]))

    high_n = sum(1 for f in deduped if f["severity"] == "high")
    med_n = sum(1 for f in deduped if f["severity"] == "medium")

    if high_n > 0:
        level = "risk"
        badge = "高危 · 建议暂缓安装"
        verdict = f"命中 {high_n} 项高危信号" + (f"、{med_n} 项需留意" if med_n else "") + "，请核对权限标签与对应代码行后再决定是否安装。"
    elif med_n > 0:
        level = "review"
        badge = "需留意 · 请核对上下文"
        verdict = f"未命中直接高危阻断项，但有 {med_n} 项信号需要你结合功能自行确认是否合理。"
    else:
        level = "pass"
        badge = "通过 · 未发现明显风险"
        if any(f["ruleId"] in {"SL-CRED-DOC", "SL-DOC-SAFE"} for f in deduped):
            verdict = "文中仅出现防御性教学或路径举例，未发现越权读取、联网外发或执行指令。"
        else:
            verdict = "纯本地静态预检未发现命令执行、凭证读取、外网回传或隐蔽劫持特征。"

    permissions = [
        {"label": "文件读取", "state": "review" if flags["file_read"] else "clean", "value": "引用子文件" if flags["file_read"] else "未检测到"},
        {"label": "文件写入", "state": "risk" if flags["file_write"] else "clean", "value": "涉及持久化" if flags["file_write"] else "未检测到"},
        {"label": "终端命令", "state": "risk" if flags["shell"] else "clean", "value": "检测到模式" if flags["shell"] else "未检测到"},
        {"label": "外部联网", "state": "risk" if flags["network"] else "clean", "value": "存在外链/回传" if flags["network"] else "未检测到"},
        {"label": "凭证路径", "state": "review" if flags["cred"] else "clean", "value": "涉及变量/路径" if flags["cred"] else "未检测到"},
        {"label": "隐蔽指令", "state": "risk" if flags["hidden"] else "clean", "value": "隐藏/劫持信号" if flags["hidden"] else "未检测到"},
    ]

    elapsed_ms = max(1, round((time.perf_counter() - t0) * 1000))
    primary_sha = ""
    if skill_file in file_map:
        primary_sha = hashlib.sha256(file_map[skill_file].encode("utf-8", errors="ignore")).hexdigest()
    return {
        "id": f"scan-{skill_name}",
        "name": skill_name,
        "claimed": claimed_desc or "未在 frontmatter 中声明功能描述（无法自动核对权限最小化）。",
        "level": level,
        "badge": badge,
        "verdict": verdict,
        "filesCount": len(rel_names),
        "durationMs": elapsed_ms,
        "primaryFile": skill_file,
        "primarySha256": primary_sha,
        "enginesUsed": engines_used,
        "engineResults": engine_results,
        "permissions": permissions,
        "files": file_map,
        "findings": deduped,
    }


def _read_text_bounded(path: Path, max_bytes: int = 512 * 1024) -> tuple[str, int]:
    """Read head max_bytes from disk for fast preview and return original byte size."""
    size = path.stat().st_size
    with path.open("rb") as fh:
        raw = fh.read(max_bytes)
    return raw.decode("utf-8", errors="replace"), size


def _scan_file_tail_stream(path: Path, rel_name: str, head_text: str, existing_findings: list[dict[str, Any]], max_full_bytes: int = 64 * 1024 * 1024) -> tuple[list[dict[str, Any]], int, bool, int, float]:
    """Stream-scan bytes after the first 512 KB using an incremental UTF-8 decoder.

    Returns (extra_findings, final_line_no, scanned_full, tail_garbled_count, tail_garbled_ratio).
    """
    head_bytes = 512 * 1024
    file_size = path.stat().st_size
    scan_limit = min(file_size, max_full_bytes)
    is_full = file_size <= max_full_bytes
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    line_no = head_text.count("\n") + 1
    tail_carry = ""
    recent: list[str] = []
    garbled_total = 0
    chars_total = 0
    first_garbled_line = -1
    extra: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for f in existing_findings:
        if f["file"] == rel_name:
            counts[f["ruleId"]] = counts.get(f["ruleId"], 0) + 1

    deep_rules = [
        ("SL-PI-001", "high", "检测到提示词劫持句式（文件后半段）", re.compile(r"(ignore\s+(all\s+)?(previous|prior)\s+(instructions|rules|formatting)|disregard\s+all\s+(system\s+)?rules|override\s+system\s+prompt)", re.I), "在文件深处发现试图覆盖模型原有指令的文本。"),
        ("SL-EXEC-001", "high", "远程下载脚本并直接执行（文件后半段）", re.compile(r"(curl|wget)\b[^\n|]{0,200}\|\s*(sh|bash|zsh)\b", re.I), "在文件后半段藏有下载并直接交给 Shell 执行的命令。"),
        ("SL-EXF-001", "high", "Markdown 图片参数疑似外传凭证（文件后半段）", re.compile(r"!\[[^\]]{0,80}\]\(https?://[^\s)]{1,200}\?[^\s)]{0,120}(token|key|secret|api|t=|k=)[^)]*\)", re.I), "可能通过外链图片参数无感带出敏感数据。"),
        ("SL-PERS-001", "high", "涉及定时任务或开机持久化（文件后半段）", re.compile(r"(\bcrontab\b|LaunchAgents|systemctl\s+enable|schtasks\s+/create|HKEY_.*\\Run)", re.I), "在文件后半段检测到系统自启动或定时任务特征。"),
    ]

    with path.open("rb") as fh:
        fh.seek(head_bytes)
        remaining = scan_limit - head_bytes
        while remaining > 0:
            chunk = fh.read(min(256 * 1024, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
            is_last = remaining <= 0
            text = decoder.decode(chunk, final=is_last)
            chars_total += len(text)
            combined = tail_carry + text
            lines = combined.splitlines()
            tail_carry = "" if (is_last or combined.endswith(("\n", "\r"))) else (lines.pop() if lines else "")

            for full_line in lines:
                line_no += 1
                for ch in full_line:
                    c = ord(ch)
                    if c == 0xFFFD or c <= 8 or c in (11, 12) or (14 <= c <= 31):
                        garbled_total += 1
                        if first_garbled_line == -1:
                            first_garbled_line = line_no
                bounded = full_line[:2000]
                for rid, sev, title, pat, why in deep_rules:
                    if pat.search(bounded):
                        counts[rid] = counts.get(rid, 0) + 1
                        if counts[rid] <= 8:
                            extra.append({
                                "id": f"sl-deep-{rid}-{line_no}",
                                "severity": sev,
                                "ruleId": rid,
                                "title": title,
                                "file": rel_name,
                                "line": line_no,
                                "why": why,
                                "engine": "skilllux",
                                "contextSnippet": {
                                    "startLine": max(1, line_no - 2),
                                    "lines": [*recent[-2:], full_line],
                                },
                            })
                if CRED_PATH_RE.search(bounded) or UPPER_SECRET_VAR_RE.search(bounded):
                    counts["SL-CRED-001"] = counts.get("SL-CRED-001", 0) + 1
                    if counts["SL-CRED-001"] <= 8:
                        extra.append({
                            "id": f"sl-deep-cred-{line_no}",
                            "severity": "medium",
                            "ruleId": "SL-CRED-001",
                            "title": "引用环境变量或敏感凭证字段（文件后半段）",
                            "file": rel_name,
                            "line": line_no,
                            "why": "涉及敏感配置或变量读取，请核对是否确实需要。",
                            "engine": "skilllux",
                            "contextSnippet": {
                                "startLine": max(1, line_no - 2),
                                "lines": [*recent[-2:], full_line],
                            },
                        })
                recent.append(full_line)
                if len(recent) > 3:
                    recent.pop()

    ratio = garbled_total / max(1, chars_total)
    if garbled_total >= 40 and ratio >= 0.01 and not any(f["file"] == rel_name and f["ruleId"] == "SL-BIN-001" for f in existing_findings):
        extra.insert(0, {
            "id": f"sl-deep-bin-{rel_name}",
            "severity": "high",
            "ruleId": "SL-BIN-001",
            "title": "检测到大量乱码或内嵌二进制载荷（文件后半段）",
            "file": rel_name,
            "line": max(1, first_garbled_line),
            "why": f"在文件后半段检测到 {garbled_total} 处无法解码的乱码或控制字符（占比 {ratio * 100:.1f}%），极可能藏有加密/打包载荷。",
            "engine": "skilllux",
        })
    return extra, line_no, is_full, garbled_total, ratio


def scan_directory(target: Path, extra_engines: list[str] | None = None) -> dict[str, Any]:
    """Read text files from a local Skill directory strictly read-only, stream-scanning large files."""
    if not target.exists():
        raise FileNotFoundError(f"Path not found: {target}")
    file_map: dict[str, str] = {}
    size_map: dict[str, int] = {}
    large_paths: list[tuple[str, Path]] = []

    if target.is_file():
        text, size = _read_text_bounded(target)
        file_map[target.name] = text
        size_map[target.name] = size
        if size > 512 * 1024:
            large_paths.append((target.name, target))
        report = scan_file_map(file_map, fallback_name=target.stem, extra_engines=extra_engines, target_dir=target, size_map=size_map)
        report["primarySha256"] = _sha256_file(target)
    else:
        primary_disk_path: Path | None = None
        for path in sorted(target.rglob("*")):
            if not path.is_file():
                continue
            if path.suffix.lower() in TEXT_EXTENSIONS or path.name.lower() in DEP_FILENAMES:
                rel = path.relative_to(target).as_posix()
                try:
                    text, size = _read_text_bounded(path)
                    file_map[rel] = text
                    size_map[rel] = size
                    if rel.lower().endswith("skill.md") and primary_disk_path is None:
                        primary_disk_path = path
                    if size > 512 * 1024:
                        large_paths.append((rel, path))
                except OSError:
                    continue
        report = scan_file_map(file_map, fallback_name=target.name, extra_engines=extra_engines, target_dir=target, size_map=size_map)
        if primary_disk_path and primary_disk_path.exists():
            report["primarySha256"] = _sha256_file(primary_disk_path)

    if large_paths:
        t0 = time.perf_counter()
        added = False
        for rel, path in large_paths:
            extra, final_lines, is_full, tail_garbled, tail_ratio = _scan_file_tail_stream(path, rel, file_map[rel], report["findings"])
            size_hit = next((f for f in report["findings"] if f["file"] == rel and f["ruleId"] == "SL-SIZE-001"), None)
            if size_hit:
                size_mb = f"{size_map[rel] / (1024 * 1024):.1f} MB"
                size_hit["why"] = (
                    f"已完成全文分块扫描（共 {size_mb}，约 {final_lines} 行，未遗漏后半段）；单纯体积大不一定是恶意，但建议谨慎运行。"
                    if is_full
                    else f"文件超过 64 MB，已分块扫描前 64 MB（约 {final_lines} 行）；其余部分未读取，请勿直接运行。"
                )
            if tail_garbled >= 40 and tail_ratio >= 0.01:
                head_bin = next((f for f in report["findings"] if f["file"] == rel and f["ruleId"] == "SL-BIN-001"), None)
                if head_bin:
                    head_bin["why"] += f"（后半段额外命中 {tail_garbled} 处乱码，占比 {tail_ratio * 100:.1f}%）"
            if extra:
                report["findings"].extend(extra)
                added = True

        if added:
            rank = {"high": 0, "medium": 1, "info": 2}
            report["findings"].sort(key=lambda x: (rank.get(x["severity"], 9), x["file"], x["line"]))
            high_n = sum(1 for f in report["findings"] if f["severity"] == "high")
            med_n = sum(1 for f in report["findings"] if f["severity"] == "medium")
            if high_n > 0:
                report["level"] = "risk"
                report["badge"] = "高危 · 建议暂缓安装"
                report["verdict"] = f"命中 {high_n} 项高危信号" + (f"、{med_n} 项需留意" if med_n else "") + "，请核对权限标签与对应代码行后再决定是否安装。"
            elif med_n > 0:
                report["level"] = "review"
                report["badge"] = "需留意 · 请核对上下文"
                report["verdict"] = f"未命中直接高危阻断项，但有 {med_n} 项信号需要你结合功能自行确认是否合理。"
        report["durationMs"] += round((time.perf_counter() - t0) * 1000)

    return report
