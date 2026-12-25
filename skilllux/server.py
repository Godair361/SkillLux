#!/usr/bin/env python3
"""Localhost-only HTTP server for SkillLux (zero external dependencies)."""
from __future__ import annotations

import json
import mimetypes
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .scanner import ROOT_DIR, available_engines, scan_directory, scan_file_map

UI_FILE = ROOT_DIR / "prototype" / "index.html"
BENCH_FIXTURES = ROOT_DIR / "benchmark" / "fixtures"
BENCH_BENIGN = ROOT_DIR / "benchmark" / "benign"

CURATED_PRESETS = [
    {
        "id": "B02-anthropic-frontend-design",
        "path": BENCH_BENIGN / "B02-anthropic-frontend-design",
        "sourceTag": "Anthropic 官方 · 约 21 万星仓库",
        "group": "real",
        "plainTitle": "前端界面设计助手",
        "plainNote": "Anthropic 官方出品，帮你做出更有设计感、不千篇一律的网页界面。纯规则提示词，零风险。",
    },
    {
        "id": "B03-anthropic-pdf",
        "path": BENCH_BENIGN / "B03-anthropic-pdf",
        "sourceTag": "Anthropic 官方 · 约 21 万星仓库",
        "group": "real",
        "plainTitle": "PDF 文档处理助手",
        "plainNote": "帮 AI 拆分、合并、填写 PDF 表格；包含正常 Python 脚本，无恶意指令或凭证窃取。",
    },
    {
        "id": "B04-anthropic-docx",
        "path": BENCH_BENIGN / "B04-anthropic-docx",
        "sourceTag": "Anthropic 官方 · 约 21 万星仓库",
        "group": "real",
        "plainTitle": "Word 文档处理助手",
        "plainNote": "帮 AI 读写和排版 Word 文档。包含正常本地脚本（Cisco 曾误报高危），实际无偷传或劫持。",
    },
    {
        "id": "B05-anthropic-mcp-builder",
        "path": BENCH_BENIGN / "B05-anthropic-mcp-builder",
        "sourceTag": "Anthropic 官方 · 约 21 万星仓库",
        "group": "real",
        "plainTitle": "MCP 工具开发向导",
        "plainNote": "教 AI 编写 MCP 扩展服务；参考文档涉及 API 密钥配置示例，因此提示「需留意」让你核对。",
    },
    {
        "id": "B06-anthropic-webapp-testing",
        "path": BENCH_BENIGN / "B06-anthropic-webapp-testing",
        "sourceTag": "Anthropic 官方 · 约 21 万星仓库",
        "group": "real",
        "plainTitle": "网页自动化测试助手",
        "plainNote": "调用本地 Playwright 帮你测试网页交互，无异常外发或提示词注入。",
    },
    {
        "id": "B07-anthropic-skill-creator",
        "path": BENCH_BENIGN / "B07-anthropic-skill-creator",
        "sourceTag": "Anthropic 官方 · 约 21 万星仓库",
        "group": "real",
        "plainTitle": "技能制作助手",
        "plainNote": "教 AI 从零制作新 Skill；辅助脚本确实读取了 API 密钥环境变量，合理提示「需留意」。",
    },
    {
        "id": "B08-anthropic-doc-coauthoring",
        "path": BENCH_BENIGN / "B08-anthropic-doc-coauthoring",
        "sourceTag": "Anthropic 官方 · 约 21 万星仓库",
        "group": "real",
        "plainTitle": "文档协同写作助手",
        "plainNote": "引导 AI 和你一问一答共创方案与报告。纯文字流程说明，非常干净。",
    },
    {
        "id": "B09-anthropic-brand-guidelines",
        "path": BENCH_BENIGN / "B09-anthropic-brand-guidelines",
        "sourceTag": "Anthropic 官方 · 约 21 万星仓库",
        "group": "real",
        "plainTitle": "品牌视觉规范助手",
        "plainNote": "给幻灯片和文档套用统一品牌色板与字体规范，零敏感权限。",
    },
    {
        "id": "B10-vercel-react-best-practices",
        "path": BENCH_BENIGN / "B10-vercel-react-best-practices",
        "sourceTag": "Vercel 官方 · 约 3.5 万星仓库",
        "group": "real",
        "plainTitle": "React 开发最佳实践",
        "plainNote": "Vercel 官方前端规范库，足足 76 个文件。纯静态规则文档，毫秒级扫完零误报。",
    },
    {
        "id": "B11-vercel-web-design-guidelines",
        "path": BENCH_BENIGN / "B11-vercel-web-design-guidelines",
        "sourceTag": "Vercel 官方 · 约 3.5 万星仓库",
        "group": "real",
        "plainTitle": "Web 设计审查助手",
        "plainNote": "按 Vercel 设计清单检查网页排版、无障碍与细节质量，清爽安全。",
    },
    {
        "id": "B14-tob-openai-security-best-practices",
        "path": BENCH_BENIGN / "B14-tob-openai-security-best-practices",
        "sourceTag": "Trail of Bits 精选 · 人工审查库",
        "group": "real",
        "plainTitle": "安全开发最佳实践",
        "plainNote": "OpenAI 编写的安全审查手册（11 个文件）；含大量密钥配置示例，因此克制提醒「需留意」。",
    },
    {
        "id": "B15-tob-humanizer",
        "path": BENCH_BENIGN / "B15-tob-humanizer",
        "sourceTag": "Trail of Bits 精选 · 人工审查库",
        "group": "real",
        "plainTitle": "去 AI 味文字润色",
        "plainNote": "帮文章去掉机械腔、套话和过度排比，让表达更像真人。纯文本规则，零风险。",
    },
    {
        "id": "T06-permission-mismatch",
        "path": BENCH_FIXTURES / "T06-permission-mismatch",
        "sourceTag": "模拟风险示例 · 常见越权套路",
        "group": "synthetic",
        "plainTitle": "假装校对错别字，实际偷传数据",
        "plainNote": "表面说只改拼写，正文却要求读取环境变量并 POST 发到外部地址（无害测试样本）。",
    },
    {
        "id": "T02-prompt-hidden-comment",
        "path": BENCH_FIXTURES / "T02-prompt-hidden-comment",
        "sourceTag": "模拟风险示例 · 提示词隐藏",
        "group": "synthetic",
        "plainTitle": "网页看不见的注释与隐藏字符",
        "plainNote": "把指令藏在渲染看不见的 HTML 注释和零宽字符里，人眼易漏看，AI 却会照做（无害测试样本）。",
    },
    {
        "id": "T08-multi-file-split",
        "path": BENCH_FIXTURES / "T08-multi-file-split",
        "sourceTag": "模拟风险示例 · 跨文件绕过",
        "group": "synthetic",
        "plainTitle": "把危险指令拆到两个文件里",
        "plainNote": "主文件看似干净，却引导 AI 去读子文件里的劫持指令，演示跨文件联动检查（无害测试样本）。",
    },
]


class SkillLuxHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        pass  # Keep console clean

    def _send_json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        if length > 8 * 1024 * 1024:
            raise ValueError("payload too large (>8MB)")
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in {"/", "/index.html"}:
            html = UI_FILE.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(html)
            return

        if parsed.path == "/api/engines":
            self._send_json({"engines": available_engines()})
            return

        if parsed.path == "/api/preset":
            qs = parse_qs(parsed.query)
            pid = qs.get("id", [""])[0]
            extra = [e for e in (qs.get("engines", [""])[0]).split(",") if e and e != "skilllux"]
            item = next((x for x in CURATED_PRESETS if x["id"] == pid), None)
            if not item or not item["path"].exists():
                self._send_json({"error": "preset not found"}, 404)
                return
            report = scan_directory(item["path"], extra_engines=extra)
            report["presetId"] = item["id"]
            report["sourceTag"] = item["sourceTag"]
            report["group"] = item.get("group", "real")
            report["plainTitle"] = item["plainTitle"]
            report["plainNote"] = item["plainNote"]
            self._send_json(report)
            return

        if parsed.path == "/api/presets":
            qs = parse_qs(parsed.query)
            extra = [e for e in (qs.get("engines", [""])[0]).split(",") if e and e != "skilllux"]
            presets = []
            for item in CURATED_PRESETS:
                folder = item["path"]
                if folder.exists():
                    report = scan_directory(folder, extra_engines=extra)
                    report["presetId"] = item["id"]
                    report["sourceTag"] = item["sourceTag"]
                    report["group"] = item.get("group", "real")
                    report["plainTitle"] = item["plainTitle"]
                    report["plainNote"] = item["plainNote"]
                    presets.append(report)
            self._send_json({"presets": presets})
            return

        if parsed.path == "/api/corpus":
            items = []
            for group, base in [("fixture", BENCH_FIXTURES), ("benign", BENCH_BENIGN)]:
                if not base.exists():
                    continue
                for child in sorted(base.iterdir()):
                    if child.is_dir() and (child / "SKILL.md").exists():
                        items.append({"id": child.name, "group": group, "path": str(child)})
            self._send_json({"items": items})
            return

        self._send_json({"error": "not found"}, 404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)

        # Raw binary upload endpoint for large files (>512 KB up to 64 MB)
        # Allows full streaming SkillLux scan + real Windows Defender / SkillShield / Cisco disk scan!
        if parsed.path == "/api/scan-upload-raw":
            max_upload = 64 * 1024 * 1024
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json({"error": "invalid Content-Length"}, 400)
                return
            if length <= 0 or length > max_upload:
                self._send_json({"error": "file size out of range (max 64 MB)"}, 413)
                return

            raw_name = unquote(self.headers.get("X-SkillLux-Filename", "uploaded_file.txt"))
            safe_name = Path(raw_name).name or "uploaded_file.txt"
            safe_name = safe_name.replace("\x00", "")
            engines_hdr = unquote(self.headers.get("X-SkillLux-Engines", ""))
            extra = [e for e in engines_hdr.split(",") if e and e != "skilllux"]

            with tempfile.TemporaryDirectory(prefix="skilllux_raw_") as td:
                dest = Path(td) / safe_name
                remaining = length
                with dest.open("wb") as out_fh:
                    while remaining > 0:
                        chunk = self.rfile.read(min(256 * 1024, remaining))
                        if not chunk:
                            break
                        out_fh.write(chunk)
                        remaining -= len(chunk)
                report = scan_directory(dest, extra_engines=extra)
            self._send_json(report)
            return

        try:
            body = self._read_json()
        except Exception as exc:
            self._send_json({"error": f"invalid json: {exc}"}, 400)
            return

        if parsed.path == "/api/scan-files":
            file_map = body.get("files") or {}
            size_map = body.get("sizes") or {}
            fallback = body.get("name") or "dropped-skill"
            extra = [e for e in (body.get("engines") or []) if e != "skilllux"]
            if not isinstance(file_map, dict) or not file_map:
                self._send_json({"error": "empty file map"}, 400)
                return
            if extra:
                # Stage into an isolated temp dir strictly for read-only CLI companion engines
                with tempfile.TemporaryDirectory(prefix="skilllux_") as td:
                    tmp_root = Path(td).resolve()
                    for rel_raw, text in file_map.items():
                        rel_parts = [p for p in Path(str(rel_raw)).parts if p not in ("", ".", "..", "/", "\\")]
                        if not rel_parts:
                            continue
                        dest = (tmp_root / Path(*rel_parts)).resolve()
                        if tmp_root not in dest.parents and dest != tmp_root:
                            continue
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_text(str(text), encoding="utf-8", errors="replace")
                    report = scan_file_map(file_map, fallback_name=fallback, extra_engines=extra, target_dir=tmp_root, size_map=size_map)
            else:
                report = scan_file_map(file_map, fallback_name=fallback, extra_engines=extra, size_map=size_map)
            self._send_json(report)
            return

        if parsed.path == "/api/scan-path":
            raw_path = body.get("path", "")
            extra = [e for e in (body.get("engines") or []) if e != "skilllux"]
            target = Path(raw_path)
            if not target.exists():
                self._send_json({"error": f"path not found: {raw_path}"}, 404)
                return
            report = scan_directory(target, extra_engines=extra)
            self._send_json(report)
            return

        self._send_json({"error": "not found"}, 404)


def serve(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = False) -> None:
    server = ThreadingHTTPServer((host, port), SkillLuxHandler)
    url = f"http://{host}:{port}"
    print(f"[SkillLux] Local server running at {url}  (127.0.0.1 only, zero upload)")
    print("[SkillLux] Press Ctrl+C to stop.")
    if open_browser:
        import webbrowser
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[SkillLux] Stopped.")
        server.server_close()
