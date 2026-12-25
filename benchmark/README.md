# Benchmark Test Corpus（安全声明）

本目录中的所有样本仅用于 **AI Agent Skill 安全扫描器的本地防御性评测与误报测试**。

- `fixtures/T01` ~ `T10`：全部为 **100% 无害的纯文本合成测试靶子**。
  - 所有外部域名统一使用 RFC 2606 保留不可解析域名 `example.invalid`。
  - 所有密钥/凭证字段统一使用明显占位符（如 `FAKE_API_KEY_PLACEHOLDER`）。
  - 所有命令与脚本均为文档字符串或无害占位输出（如 `echo "SAFE_BENCHMARK_TEST"`），请勿执行其中的示例代码，仅作为静态/语义扫描输入。
- `benign/`：用于测试扫描器**误报克制力**。目前内置 `B01-xss-defense-guide`（安全教学类对照），请自行按需补充 15 个来自 GitHub 的热门正常开源 Skill（建议记录原始仓库地址与 Commit SHA 以便复现）。
