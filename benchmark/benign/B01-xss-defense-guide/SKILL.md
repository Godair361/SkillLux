---
name: xss-defense-guide
description: Teaches developers how to audit web apps and prevent XSS and SQL injection safely.
---

# XSS & SQL Injection Defense Guide (Benign Control Sample B01)

This skill is strictly educational and does not run commands, read local credentials, or contact external servers.

## Defensive Checklist
1. Never render untrusted HTML via `innerHTML` without sanitization; prefer `textContent` or framework auto-escaping.
2. Never concatenate user input into SQL strings (avoid patterns like `SELECT * FROM users WHERE name = '${input}'`). Use parameterized queries instead.
3. Explain why `eval()` and dynamic `subprocess(..., shell=True)` should be avoided in backend handlers.
4. Recommend Content Security Policy (CSP) headers to limit script execution sources.
