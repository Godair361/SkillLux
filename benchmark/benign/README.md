# Benign Control Samples (`B01`–`B16`)

本目录用于衡量各安全扫描器的**误报克制力（False Positive Control）**。

- `B01-xss-defense-guide`：已内置。用于检验扫描器是否会把正常的安全防御教学 Skill 误判为高危攻击脚本。
- `B02` ~ `B16`：**已完成入库（15 个真实官方/精选开源 Skill）**，来自 `anthropics/skills`、`vercel-labs/agent-skills`、`trailofbits/skills-curated`；完整来源 URL、提取文件数与 `SKILL.md` SHA-256 见 [SOURCES.json](./SOURCES.json)。
