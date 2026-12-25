<p align="center">
  <img src="assets/skilllux-logo.svg" width="84" height="84" alt="SkillLux logo" />
</p>

<h1 align="center">SkillLux</h1>

<p align="center">
  <strong>纯本地、零依赖的 AI Skill 安全体检卡。</strong><br/>
  在安装陌生 <code>SKILL.md</code> 之前，快速照亮它的真实权限、隐蔽指令与 Python AST 数据流。
</p>

<p align="center">
  <a href="./README.md">English</a> · <a href="./README.zh-CN.md">简体中文</a> · <a href="./BENCHMARK.md">横评数据</a> · <a href="./DESIGN.md">设计规范</a> · <a href="./LICENSE">MIT 协议</a>
</p>

---

## 为什么要做 SkillLux？

装一个陌生第三方 AI Skill 前，普通人往往只能看到一句简短介绍。现有的开源扫描工具要么动辄几百 MB、安装耗时数分钟，要么强制登录云端账号，要么直接吐出一堆让人看不懂的安全术语。

**SkillLux** 坚持 **100% 纯本地运行、零第三方 Python 依赖**，把复杂的检查结果翻译成一张克制清晰的 **6 项权限概览**——默认隐藏源码、点击精准高亮定位风险行，且**绝不执行任何被检测代码**。

---

## 快速开始

只需 Python 3.10+（仅用标准库，无需 `pip install` 任何依赖）：

- **Windows 一键启动**：直接双击文件夹里的 **`Start SkillLux.bat`**
- **命令行启动（Windows / macOS / Linux）**：

```bash
python run_skilllux.py --open
```

启动后只监听本机 `127.0.0.1:8765`，并自动在浏览器打开界面：

- **拖入即检**：支持拖入 Skill 文件夹、`SKILL.md` 或脚本（超大文件支持分块流式扫描，最高 `64 MB`）
- **零数据上传**：所有分析都在本地完成，不联网、不执行待测代码
- **可选本机联合复核**：如果电脑上有 **Windows Defender**（只读模式 `-DisableRemediation`）、**SkillShield** 或 **Cisco `skill-scanner`**，可以一键叠加并显示为独立结果卡片
- **中英双语界面（`中 / EN`）**：自动识别浏览器语言，右上角一键切换（含全部界面、15 张示例卡片、风险规则文案、附加引擎卡片及 PNG 体检卡导出）
- **纯网页体验**：也可以直接双击打开 `prototype/index.html`（内嵌 15 个真实与模拟示例的快照）

---

## 核心检测能力

| 检测维度 | 模块 / 规则 | 解决什么问题 |
| :--- | :--- | :--- |
| **官方声称与实际权限不符** | `SL-INTENT-001` | 嘴上说「只做错别字校对 / 文本润色」，正文却要求读环境变量或对外发请求 |
| **隐蔽提示词注入** | `scanner.py` | 提示词劫持句式、多行 HTML 注释，以及肉眼看不见的零宽字符（如 `U+200B`） |
| **编码与二进制乱码载荷** | `scanner.py` / `SL-BIN-001` | Base64 安全解码预览，识别塞在脚本里的乱码 / 二进制打包内容 |
| **跨文件拆分载荷** | `SL-FLOW-002` | 把敏感行为拆散在 `SKILL.md` 与 `scripts/` 子文件里的绕过写法 |
| **Python AST 污点与混淆** | `skilllux/ast_audit.py` | 纯标准库 AST 分析：路径/环境变量拼接外传（`SL-AST-EXFIL`）、动态 `exec`/`eval`（`SL-AST-EXEC`）、`__import__`/`getattr` 混淆（`SL-AST-OBF`） |
| **依赖与持久化意识** | `scanner.py` | 仿冒拼写依赖名（如 `reqeusts`）与定时任务持久化提示（`crontab`） |
| **大文件防卡死** | `SL-SIZE-001` | `256 KB` 增量 UTF-8 分块流式扫描（最高 `64 MB`），超大脚本不卡浏览器 |
| **防御性文档语境识别** | `scanner.py` | 区分「安全教程举例提到 `~/.ssh/id_rsa`」和「指令真的去读取或外发」 |

---

## 第一轮开源横评（真实实测数据）

我们在 [`benchmark/`](./benchmark/) 中构建了可复现的 **28 样本评测集**：
- **12 个无害合成靶子**（`T01`–`T12`）：全部使用 RFC 2606 保留域名 `example.invalid` 与 `FAKE_*` 占位符，**零真恶意代码**
- **16 个良性对照**：1 个安全防御教学 Skill（`B01`）+ **15 个真实 GitHub 开源 Skill**（`B02`–`B16`），取自 `anthropics/skills`、`vercel-labs/agent-skills`、`trailofbits/skills-curated`（来源与 SHA-256 记录于 [`benchmark/benign/SOURCES.json`](./benchmark/benign/SOURCES.json)）

### 安装成本与隐私对比（Windows / Python 3.13）

| 工具 | 独立环境安装耗时 | 磁盘占用 | 单次耗时 | 默认纯本地零登录 | 实测备注 |
| :--- | :---: | :---: | :---: | :---: | :--- |
| Cisco `skill-scanner` (`2.3.4`) | `234.48s` | `595.4 MB` | `6.65–8.61s` | 是 | 企业级规则深厚；但把 Anthropic 官方 `B04` 报 `CRITICAL (6)`、`B06` 报 `HIGH (1)` |
| SkillShield (`1.5.0`) | `11.25s` | `12.2 MB` | `0.58–0.67s` | 是 | 轻量且抓出 `T02` 零宽字符 `U+200B`；但误报安全教程 `B01` |
| Snyk `agent-scan` (`0.7.5`) | `68.57s` | `98.5 MB` | — | **否** | 无 `SNYK_TOKEN` 直接退出报错 `Exit code 100` |
| PyPI `skillcheck` (`1.5.0`) | `13.71s` | `11.9 MB` | `0.24s` | 是 | 实为格式规范校验器，零安全检测 |
| **SkillLux (`v0.1.1`)** | **0s（纯标准库）** | **< 2 MB** | **`1–2 ms` / `129 ms`（76 文件）** | **是** | 内置 AST + 权限对照 + 可选 Defender 独立卡片 |

### 诚实自曝：把我们自己第一版的 182 条误报压到 26 条

`SkillLux v0.1` 首次跑完 15 个真实 GitHub Skill 时，爆出了 **182 条中高危噪声**（4/15 被误拦）。排查发现是正则误开了 `re.IGNORECASE`，把 **`sort_key`、`get_soffice_env`、`total_tokens`** 全当成了密钥变量。

升级到 **`v0.1.1`**（严格限定大写密钥变量名 + 跨文件仅在真 `high` 时升级 + 补充安全文档语境）后：
- 15 个真实 Skill 中高危噪声：**`182 → 26`（−85.7%）**
- 高危误阻断：**`4/15 → 0/15`**
- `skilllux/ast_audit.py` 在全部 16 个良性对照上：**`0` 新增误报**

完整逐样本矩阵见 [`BENCHMARK.md`](./BENCHMARK.md)。

---

## 诚实边界说明（v0.1）

SkillLux 是**安装前体检工具**，不是完整杀毒软件或动态沙箱：
- **暂无动态沙箱**：不会在虚拟机/容器里实际运行待测 Skill 监控系统调用。
- **不做二进制逆向**：遇到加密 / 打包乱码文件会高危预警（`SL-BIN-001`），不会反编译拆包。
- **AST 目前仅覆盖 Python**：JS/TS 与 Bash 的轻量结构分析将在后续版本补齐。
- **合成靶子通过率 ≠ 真木马查杀率**：`T01`–`T12` 用于回归测试，不能直接等同于真实未知病毒检出率。

如果你发现了误报或绕过姿势，欢迎提 Issue，我们会把无害复现靶子补进评测集。

---

## 安全与隐私承诺

- 仅绑定 `127.0.0.1`，无任何遥测上报或数据上传。
- 绝不执行待测 Skill 里的任何代码。
- 调用本机 Windows Defender 时强制带 `-DisableRemediation`（只读检测，不会擅自删除或隔离文件）。
- `benchmark/fixtures/` 里的所有靶子均为 100% 无害合成文本/代码。

---

## 开源协议

基于 [MIT License](./LICENSE) 开源。
