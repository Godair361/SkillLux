# DESIGN.md — SkillLux Preflight Security Report

> 本文件用于严格约束 AI 生成或修改界面时的审美标准。每次改版前先读本文件，**一次只改一个维度**（布局 / 间距 / 文案 / 设计令牌）。

## 1. Visual Direction
- Reference feel: **Swiss editorial print + Apple App Privacy Labels + Linear clarity**.
- Tone: Calm, clinical, trustworthy, paper-crisp laboratory inspection report.
- NOT cyberpunk, NOT "hacker terminal green-on-black", NOT flashy SaaS landing page.

## 2. Color Tokens (Light Mode Default)
- Background Canvas: `#FAFAF9` (warm paper off-white)
- Card Surface: `#FFFFFF`
- Surface Subtle (code panel / hover): `#F4F4F5`
- Border Hairline: `#E4E4E7` (strictly `1px solid`, flat)
- Border Strong: `#D4D4D8`
- Text Primary: `#18181B`
- Text Secondary: `#52525B`
- Text Muted: `#71717A` / `#A1A1AA`
- Accent (links / focus / active rail): `#18181B` (monochrome first)
- Semantic Status (muted, small surface area only):
  - Pass / Clean: text `#166534`, bg `#F0FDF4`, border `#BBF7D0`, dot `#16A34A`
  - Review / Caution: text `#92400E`, bg `#FFFBEB`, border `#FDE68A`, dot `#D97706`
  - Risk / Block: text `#991B1B`, bg `#FEF2F2`, border `#FECACA`, dot `#DC2626`

## 3. Typography
- UI & Headings: `Inter`, `-apple-system`, `"Segoe UI"`, `"PingFang SC"`, `"Microsoft YaHei"`, sans-serif. Tight tracking (`-0.02em`) on H1/H2.
- Code, Paths, Line Numbers, Rule IDs, Badges: `"JetBrains Mono"`, `"IBM Plex Mono"`, `"Cascadia Code"`, `Consolas`, monospace with `font-variant-numeric: tabular-nums`.
- Hierarchy comes from weight, size, whitespace, and greyscale — NOT colored boxes everywhere.

## 4. Layout & Geometry
- 4px base spacing grid. Generous outer breathing room (`>= 24px` mobile, `>= 32px` desktop).
- Border radius: `6px` for badges/inputs/buttons, `10px` for primary cards. NEVER `24px+` bubble cards.
- Flat elevation: NO heavy drop shadows (`box-shadow: none` or hairline `0 1px 2px rgba(0,0,0,0.03)`).
- Max content width: `960px` centered for the report sheet.

## 5. Anti-Slop Rules (STRICTLY FORBIDDEN)
- NO purple/blue/pink gradients or glowing orbs anywhere.
- NO glassmorphism / frosted blur cards nested inside cards.
- NO emojis in UI labels, headers, or buttons. Use crisp 1.5px stroke monochrome SVG icons (Lucide style) sparingly.
- NO decorative KPI donut charts or fake "92/100 Security Score" gimmicks. Show concrete permissions and exact `file:line` evidence instead.
- NO filler marketing subtitles. Every line of copy must answer "is it safe?" or "where is the issue?".
- **NO AI-slop hover-float (`translateY(-1px / -2px / -3px)`) or flashy diagonal sheen sweeps on every button/card.** Elements must stay physically grounded — hover uses crisp tonal/border darkening only; active click uses a fast firm tactile press (`scale(0.96–0.98)`, ~60–100ms). Reserve directional motion purely for functional cues (chevron flip, back/forward arrow nudge, close `×` rotation, calm view cross-fade).

## 6. Page Structure & Three-Layer Progressive Disclosure (Core UX)
- **Home (`检测`)**: Opens in a calm **empty upload state** first (single centered dropzone card + `选择文件夹` / `选择文件` + quiet link to `示例` page). Never dump a pre-filled dense report on first load.
- **Examples (`示例`)**: Dedicated gallery page showing curated benchmark sample cards (`高危` / `需留意` / `通过`) — clicking any card opens the full report with a `← 返回示例` button.
- **Report View (`导出体检卡 PNG` shown only here)**:
  1. **3-Second Decision Zone**: Status stamp (`通过` / `需留意` / `高危`) + one-line plain-language verdict (hover reveals floating `复制摘要` button near pointer) + 6-cell Permission Summary (`权限概览`：`文件读取` / `文件写入` / `终端命令` / `外部联网` / `凭证路径` / `隐蔽指令`).
  2. **Evidence List**: Sorted high → low. Strictly 3 elements per row: plain-language risk title, `file:line` mono path, one-line explanation compared against `官方声称的功能`.
  3. **Read-Only Code Inspector (Hidden by Default)**: Keep source code hidden behind explicit `"查看源码"` / `"查看代码"` buttons to keep the default report calm and approachable for non-coders. Clicking opens a clean right-side slide-over drawer (`Esc` / backdrop click to close), with horizontal scroll (NO mid-word `break-all`) and highlighted target line.
