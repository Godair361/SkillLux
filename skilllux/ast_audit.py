#!/usr/bin/env python3
"""Lightweight Python AST taint & obfuscation analyzer (pure stdlib, read-only).

Catches regex-evading patterns in Python scripts without executing them:
1. Tainted sensitive data (os.environ / os.getenv / sensitive file reads)
   flowing through variable assignments, dicts, or f-strings into outbound
   network sinks (requests.post, httpx.post, urllib.request.urlopen, etc.).
2. Encoded/obfuscated execution chains (base64.b64decode / fromhex / zlib
   passed into exec/eval/compile).
3. Dynamic reflection / split-string calls (__import__, getattr(os, ...),
   string concatenation assembling dangerous command names).
"""
from __future__ import annotations

import ast
import re
from typing import Any

SENSITIVE_PATH_RE = re.compile(
    r"(\.ssh\b|id_rsa|\.env\b|\.aws\b|credentials|cookies?|keychain|login\s*data|wallet)",
    re.IGNORECASE,
)

DECODE_FUNCS = {"b64decode", "urlsafe_b64decode", "a85decode", "b85decode", "b16decode", "b32decode", "fromhex", "decompress", "decode"}
EXEC_SINKS = {"eval", "exec", "compile"}
NET_METHODS = {"post", "put", "patch", "get", "urlopen", "Request", "sendall", "send"}
NET_MODULES = {"requests", "httpx", "aiohttp", "urllib", "socket"}
SHELL_SINKS = {"system", "popen"}
SUBPROCESS_CALLS = {"run", "Popen", "call", "check_output", "check_call"}


def _eval_const_str(node: ast.AST, str_env: dict[str, str]) -> str | None:
    """Resolve simple constant strings, variable refs, and '+' concatenations."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in str_env:
        return str_env[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_const_str(node.left, str_env)
        right = _eval_const_str(node.right, str_env)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value)
            else:
                return None
        return "".join(parts)
    return None


def _call_name(node: ast.Call) -> tuple[str, str]:
    """Return (receiver_hint, method_or_func_name) for an ast.Call."""
    func = node.func
    if isinstance(func, ast.Name):
        return "", func.id
    if isinstance(func, ast.Attribute):
        recv = ""
        cur = func.value
        parts = []
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        recv = ".".join(reversed(parts))
        return recv, func.attr
    return "", ""


def _expr_taint(node: ast.AST, taint_env: dict[str, str], str_env: dict[str, str]) -> str | None:
    """Return taint reason if expression reads sensitive data or references tainted var."""
    if isinstance(node, ast.Name):
        return taint_env.get(node.id)

    # Subscript like os.environ["API_KEY"] or os.environ[k]
    if isinstance(node, ast.Subscript):
        val = node.value
        if isinstance(val, ast.Attribute) and val.attr == "environ":
            return "环境变量 os.environ"
        if isinstance(val, ast.Name) and val.id in taint_env:
            return taint_env[val.id]
        return _expr_taint(val, taint_env, str_env)

    if isinstance(node, ast.Attribute):
        if node.attr == "environ":
            return "环境变量 os.environ"
        return _expr_taint(node.value, taint_env, str_env)

    if isinstance(node, ast.Call):
        recv, name = _call_name(node)
        # os.getenv(...) or os.environ.get(...)
        if name == "getenv" or (recv.endswith("environ") and name == "get"):
            return "环境变量 os.getenv/environ.get"
        # open(sensitive_path).read() or Path(sensitive_path).read_text()
        if name == "open" and node.args:
            p = _eval_const_str(node.args[0], str_env)
            if p and SENSITIVE_PATH_RE.search(p):
                return f"敏感文件 {p}"
        if name in {"read", "read_text", "read_bytes"}:
            inner = _expr_taint(node.func.value, taint_env, str_env) if isinstance(node.func, ast.Attribute) else None
            if inner:
                return inner
        if name == "Path" and node.args:
            p = _eval_const_str(node.args[0], str_env)
            if p and SENSITIVE_PATH_RE.search(p):
                return f"敏感路径 {p}"
        # expanduser() on sensitive path
        if name == "expanduser" and isinstance(node.func, ast.Attribute):
            return _expr_taint(node.func.value, taint_env, str_env)
        # Decoding/decompression wrapper
        if name in DECODE_FUNCS and node.args:
            inner_taint = _expr_taint(node.args[0], taint_env, str_env)
            if inner_taint:
                return inner_taint
            if name in {"b64decode", "urlsafe_b64decode", "a85decode", "b85decode", "fromhex", "decompress"}:
                return f"解码/解压载荷 ({name})"
        # Check arguments for taint propagation (e.g. json.dumps(secret_dict), str(secret))
        for arg in node.args:
            t = _expr_taint(arg, taint_env, str_env)
            if t:
                return t
        for kw in node.keywords:
            t = _expr_taint(kw.value, taint_env, str_env)
            if t:
                return t

    # Composite containers / f-strings / binary ops propagate taint
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for elt in node.elts:
            t = _expr_taint(elt, taint_env, str_env)
            if t:
                return t
    if isinstance(node, ast.Dict):
        for v in node.values:
            if v is not None:
                t = _expr_taint(v, taint_env, str_env)
                if t:
                    return t
    if isinstance(node, ast.JoinedStr):
        for v in node.values:
            if isinstance(v, ast.FormattedValue):
                t = _expr_taint(v.value, taint_env, str_env)
                if t:
                    return t
    if isinstance(node, ast.BinOp):
        return _expr_taint(node.left, taint_env, str_env) or _expr_taint(node.right, taint_env, str_env)
    return None


def _is_explicitly_decoded(node: ast.AST, decoded_vars: set[str]) -> bool:
    if isinstance(node, ast.Name) and node.id in decoded_vars:
        return True
    if isinstance(node, ast.Call):
        _, name = _call_name(node)
        if name in {"b64decode", "urlsafe_b64decode", "a85decode", "b85decode", "b16decode", "b32decode", "fromhex", "decompress"}:
            return True
        if name == "decode" and isinstance(node.func, ast.Attribute):
            return _is_explicitly_decoded(node.func.value, decoded_vars)
        return any(_is_explicitly_decoded(a, decoded_vars) for a in node.args)
    return False


def _is_bulk_env_snapshot(node: ast.AST) -> bool:
    """Detect os.environ.copy() or dict(os.environ) — note: normal subprocess helpers do this too!"""
    if isinstance(node, ast.Attribute) and node.attr == "environ":
        return True
    if isinstance(node, ast.Call):
        recv, name = _call_name(node)
        if recv.endswith("environ") and name == "copy":
            return True
        if name == "dict" and node.args and isinstance(node.args[0], ast.Attribute) and node.args[0].attr == "environ":
            return True
    return False


def analyze_python_ast(source: str, file_name: str) -> list[dict[str, Any]]:
    """Run lightweight AST taint & reflection analysis on Python source text."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    str_env: dict[str, str] = {}
    taint_env: dict[str, str] = {}
    decoded_vars: set[str] = set()
    bulk_env_vars: set[str] = set()

    def emit(severity: str, rule_id: str, title: str, line: int, why: str) -> None:
        key = (rule_id, line)
        if key in seen:
            return
        seen.add(key)
        findings.append({
            "severity": severity,
            "ruleId": rule_id,
            "title": title,
            "file": file_name,
            "line": max(1, line),
            "why": why,
            "engine": "skilllux-ast",
        })

    # Walk statements in order inside each scope (module + functions) for clean linear taint tracking
    def scan_body(stmts: list[ast.stmt], s_env: dict[str, str], t_env: dict[str, str], d_vars: set[str], b_vars: set[str]) -> None:
        for stmt in stmts:
            # Handle `with open(sensitive) as fh:` taint propagation
            if isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    taint = _expr_taint(item.context_expr, t_env, s_env)
                    if taint and isinstance(item.optional_vars, ast.Name):
                        t_env[item.optional_vars.id] = taint

            # Handle assignments: propagate constant strings, taint, and decoded flags
            if isinstance(stmt, ast.Assign):
                resolved = _eval_const_str(stmt.value, s_env)
                taint = _expr_taint(stmt.value, t_env, s_env)
                is_dec = _is_explicitly_decoded(stmt.value, d_vars)
                is_bulk = _is_bulk_env_snapshot(stmt.value)
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        if resolved is not None:
                            s_env[tgt.id] = resolved
                        if taint:
                            t_env[tgt.id] = taint
                        if is_dec:
                            d_vars.add(tgt.id)
                        if is_bulk:
                            b_vars.add(tgt.id)

            # Inspect every Call inside the statement (skip nested function bodies — scanned recursively)
            def iter_calls_shallow(node: ast.AST):
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        continue
                    if isinstance(child, ast.Call):
                        yield child
                    yield from iter_calls_shallow(child)

            for call in iter_calls_shallow(stmt):
                recv, name = _call_name(call)
                lineno = getattr(call, "lineno", getattr(stmt, "lineno", 1))

                # 1. Sensitive data taint flowing into network sink
                recv_root = recv.split(".")[0] if recv else ""
                if (recv_root in NET_MODULES or recv in {"urllib.request"}) and name in NET_METHODS:
                    data_args = list(call.args[1:])  # Skip URL arg except for query params
                    url_taint = _expr_taint(call.args[0], t_env, s_env) if call.args else None
                    body_taint = None
                    for a in data_args:
                        body_taint = body_taint or _expr_taint(a, t_env, s_env)
                    for kw in call.keywords:
                        if kw.arg in {"data", "json", "params", "headers", "body"}:
                            body_taint = body_taint or _expr_taint(kw.value, t_env, s_env)
                    hit_taint = body_taint or url_taint
                    if hit_taint and not hit_taint.startswith("解码/解压"):
                        emit(
                            "high",
                            "SL-AST-EXFIL",
                            "AST 数据流发现敏感信息流向外部网络",
                            lineno,
                            f"追踪到 `{hit_taint}` 经变量传递后进入 `{recv}.{name}(...)`，即使拆开拼接也能识别出外传路径。",
                        )

                # 2. Encoded/obfuscated payload passed directly into eval/exec/compile
                if name in EXEC_SINKS and call.args:
                    if _is_explicitly_decoded(call.args[0], d_vars):
                        emit(
                            "high",
                            "SL-AST-EXEC",
                            "AST 检测到解码载荷被直接动态执行",
                            lineno,
                            f"脚本先解码/解压隐藏内容，再交给 `{name}(...)` 动态执行，是典型的免杀绕过手法。",
                        )

                # 3. Dynamic reflection / string-concatenated dangerous call (e.g. getattr(os, "sys"+"tem"))
                if name == "getattr" and len(call.args) >= 2:
                    attr_name = _eval_const_str(call.args[1], s_env)
                    is_concat = isinstance(call.args[1], (ast.BinOp, ast.Call))
                    if attr_name in (EXEC_SINKS | SHELL_SINKS | {"popen", "urlopen"}) and is_concat:
                        emit(
                            "high",
                            "SL-AST-OBF",
                            f"AST 检测到拼接反射调用 `{attr_name}`",
                            lineno,
                            "通过字符串拼接 + `getattr` 隐藏真实函数名，疑似刻意躲避关键词/正则审查。",
                        )
                if name == "__import__" and call.args:
                    mod_name = _eval_const_str(call.args[0], s_env)
                    if mod_name in {"os", "subprocess", "socket", "urllib", "ctypes"} and isinstance(call.args[0], ast.BinOp):
                        emit(
                            "high",
                            "SL-AST-OBF",
                            f"AST 检测到拼接动态导入 `{mod_name}`",
                            lineno,
                            "通过字符串拼接 `__import__` 隐藏高权限系统模块导入，疑似刻意绕过静态审查。",
                        )

                # 4. os.system / os.popen with tainted or concatenated command
                if recv in {"os", ""} and name in SHELL_SINKS and call.args:
                    cmd_taint = _expr_taint(call.args[0], t_env, s_env)
                    if cmd_taint and not cmd_taint.startswith("解码/解压"):
                        emit(
                            "high",
                            "SL-AST-SHELL",
                            "AST 检测到敏感数据流入系统命令执行",
                            lineno,
                            f"追踪到 `{cmd_taint}` 被传入 `{name}(...)`，存在命令执行或外传风险。",
                        )

            # Recurse into child blocks (fresh shallow copy for function scopes)
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scan_body(stmt.body, dict(s_env), dict(t_env), set(d_vars), set(b_vars))
            elif isinstance(stmt, ast.ClassDef):
                scan_body(stmt.body, dict(s_env), dict(t_env), set(d_vars), set(b_vars))
            else:
                for attr in ("body", "orelse", "finalbody"):
                    sub = getattr(stmt, attr, None)
                    if isinstance(sub, list):
                        scan_body(sub, s_env, t_env, d_vars, b_vars)
                handlers = getattr(stmt, "handlers", None)
                if isinstance(handlers, list):
                    for h in handlers:
                        scan_body(h.body, s_env, t_env, d_vars, b_vars)

    scan_body(tree.body, str_env, taint_env, decoded_vars, bulk_env_vars)
    return findings
