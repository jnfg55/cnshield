# CNShield (`jnfg55/cnshield`)

[![CI](https://github.com/jnfg55/cnshield/actions/workflows/ci.yml/badge.svg)](https://github.com/jnfg55/cnshield/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![MoonBit](https://img.shields.io/badge/MoonBit-1.0--rc3-purple.svg)](https://www.moonbitlang.com/)
[![Targets](https://img.shields.io/badge/Targets-wasm%20%7C%20wasm--gc%20%7C%20js%20%7C%20native%20check-brightgreen.svg)](#multi-target-support)

**纯 MoonBit 编写的中国财税/国标数据校验引擎、零正则敏感信息扫描器与 LLM / JSONL 可逆脱敏保险库。**

*Pure-MoonBit Chinese tax & national standards validator (GB 11643 / GB 32100 / GB 11714 / ISO 7812 / STA E-Invoice / PBOC RMB), zero-regex deterministic PII & secret scanner, and reversible LLM/JSON/JSONL redaction vault.*

---

## 核心定位与生态差异 / Positioning & Ecosystem Comparison

在调用大模型处理**中国财务报销单、电子发票、合同工单和业务日志**时，开发者同时面临两类耦合需求：一是依据国标与税务总局编码规则做格式和校验和验证（减少把日期型订单号误报为已验证银行卡或数电票）；二是在发送给 LLM 前对文本与 JSON/JSONL 做本地可逆脱敏，回复后再做 JSON 语义安全的无损还原并检测模型幻觉占位符。

`CNShield` 聚焦于 **「中国财税业务数据校验 + 大模型本地可逆脱敏闭环」**，**零第三方依赖**（仅依赖 `moonbitlang/core`），统一编译到 `wasm`、`wasm-gc`、`js`（并通过 `native` 静态检查）。

与 `mooncakes.io` 生态中已有相关包的定位分工对比：

| 包名 / Package | 主要侧重 | 与 CNShield 的核心差异 |
| :--- | :--- | :--- |
| `sssssurf/checkdigit` | 通用校验位与部分证件校验 | 专注校验位算法；不含数电票/VAT 发票规则、PBOC 人民币 `Int64` 大写互转、LLM 可逆保险库与 JSON/JSONL AST 脱敏 |
| `123123213weqw/moon_scrub` | 通用离线文本/JSON 清理与脱敏 | 专注通用脱敏；不含中国国标/财税业务解析（身份证/USCC/组织机构代码/数电票/VAT/人民币大写）及中文报销订单号消歧 |
| `yzyqwd/moonleak` | 可逆 AI 敏感信息脱敏 | 专注通用密钥/敏感词可逆脱敏；不含中国财税编码规则库、JSON 转义无损 AST 还原及严格 JSONL 错行隔离机制 |
| **`jnfg55/cnshield`** | **中国财税国标校验 + LLM/JSONL 可逆脱敏一体化工具库** | 单一零依赖库打通「财税表单校验 → 自由文本/JSON/JSONL 脱敏 → 风险提示门禁 → 语义安全本地还原 → 零泄露审计」 |

---

## 架构设计 / Architecture

```mermaid
flowchart TD
    Input["Raw Text / Multi-Turn Prompt / JSON / JSONL"] --> Scanner["scanner: Zero-Regex Deterministic Lexical Scanner (11 Built-in + Custom)"]
    Scanner --> CNID["cnid: GB 11643-1999 & GB/T 2260"]
    Scanner --> USCC["uscc: GB 32100-2015 & GB 11714-1997"]
    Scanner --> Finance["finance: ISO 7812 Luhn, STA E-Invoice/VAT, PBOC RMB Int64, CN Phone/Plate"]
    Scanner --> Tech["Tech Detectors: Email, IPv4, JWT, Cloud/AI API Keys, Custom Rules"]
    CNID --> Resolve["Overlap Resolver (Max-Risk Preservation) + Confidence Tiering + Line/Col"]
    USCC --> Resolve
    Finance --> Resolve
    Tech --> Resolve
    Resolve --> Vault["vault: RedactionVault"]
    Vault --> Mode1["ReversibleToken (<CN_ID_1>) + JSON-AST Safe Restore + Literal Collision Guard"]
    Vault --> Mode2["PartialMask / CategoryTag / Non-Crypto FNV-1a HashPseudonym"]
    Vault --> JsonAST["Structured JSON AST & Strict JSONL Quarantine Redactor"]
    Vault --> Audit["Advisory Risk Gate & Zero-Leak Audit Reports (Markdown & JSON)"]
```

---

## 核心模块与规则覆盖 / Packages & Standards Matrix

| 模块 / Package | 覆盖规范与能力 | 验证机制与重要边界 |
| :--- | :--- | :--- |
| **`cnid`** | **GB 11643-1999** 公民身份号码、**GB/T 2260** 34 省编码、15 位升 18 位（含 `996–999` 百岁规则） | ISO 7064:1983 MOD 11-2 校验 + 精确公历闰年；拒绝 `xx0000` 纯省级地址码（港澳台居住证 `810000/820000/830000` 除外）。仅做格式与校验和规则校验，不替代公安联网实名核验。 |
| **`uscc`** | **GB 32100-2015** 统一社会信用代码（含 `100000` 国家级登记机关、村委会 `54` / 居委会 `55` 类别）、**GB 11714-1997** 组织机构代码 | 外层 Base-31 MOD 31 + 内嵌第 9–17 位组织机构代码 MOD 11 双重校验。 |
| **`finance`** | **国家税务总局 2024 年 11 号公告** 20 位全电发票（数电票，第 6–20 位为 15 位顺序编码）与 10/12 位增值税发票代码（区分 `11` 电普、`12` 通行费、`13` 电专及 1995 年等历史 10 位版别）；**PBOC 人民币财务大写双向无损转换**（`Int64` 分整数，含 `Int64.min_value` 与严格降序单位语法校验）；**ISO/IEC 7812** 银行卡 Luhn + BIN（拒绝全同数字退化串）；中国手机号（含空格/连字符分组与 `86`/`+86`）、固话、普通 7 位与新能源 8 位车牌（含扩展字母段如 `豫AE12345`） | 仅做公开编码规则与数学校验和检验，不替代税务局发票查验接口真伪核验。 |
| **`scanner`** | 零正则线性扫描 **11 类内置敏感实体**（身份证、USCC、银行卡、数电票、手机号、固话、车牌、邮箱、IPv4、JWT、常见云/AI API 密钥）+ 用户自定义前缀规则（`Custom`） | 词边界守卫 + 订单号上下文消歧 + 置信度分级（`Verified` / `Heuristic`，无校验位特征的数电票固定标为 `Heuristic`）+ 重叠冲突保留最高风险等级 + Unicode 码点行列定位。 |
| **`vault`** | **4 种脱敏模式**（`ReversibleToken` / `PartialMask` / `CategoryTag` / `HashPseudonym`）；JSON AST 递归脱敏（大小写对称敏感键规则，覆盖字符串、数值、布尔、数组与嵌套对象）与 **JSON 转义安全还原**；原文已有占位符字样防碰撞保护；自定义大小写标签还原；多轮对话一致脱敏；**严格 JSONL 错行隔离**（`strict=true` 默认隔离坏行）；敏感数据风险提示评分门禁与零泄露审计报告（不输出原文及动态 JSON 键名） | 还原阶段检测并报告未注册占位符（`unknown_tokens`），由调用方决定后续策略；风险评分为启发式提示（不替代法定 PIPL 影响评估）；`HashPseudonym` 使用非密码学 FNV-1a-64 哈希。 |
| **`cnshield` + `cmd/main`** | 根门面 API + 命令行演示工具（5 组固定场景 + `--json` / `--text` 自定义输入端到端分析） | 零第三方依赖，一键复现。 |

---

## 快速开始 / Quick Start

### 1. 作为外部依赖安装 / Install from `mooncakes.io`

```bash
moon add jnfg55/cnshield
```

在你的包 `moon.pkg` 中声明导入：

```moonbit
import {
  "jnfg55/cnshield",
  "jnfg55/cnshield/vault",
  "jnfg55/cnshield/scanner",
}
```

最小可运行示例：

```moonbit
fn main {
  let vault = @cnshield.new_vault(mode=@vault.ReversibleToken)
  let raw = "{\"order_no\":\"2026122800001001\",\"invoice\":\"2444 2000 0001 2345 6789\",\"token\":\"样例\\\"甲\"}"
  let redacted = vault.redact_json(raw, indent=0).unwrap()
  println("Redacted: " + redacted)
  let restored = vault.restore(redacted)
  println("Restored: " + restored.restored_text)
  println("Risk block: " + vault.assess_risk().should_block.to_string())
}
```

### 2. 从源码构建、测试、基准与自定义输入演示 / Build, Test, Bench & CLI

环境要求：[MoonBit Toolchain](https://www.moonbitlang.com/download/)（本仓库在 `moonc v1.0.0-rc3` / `moon 0.1.20261218` 验证通过）。

```bash
# 1. 静态检查与格式化校验（零警告门禁）
moon check --deny-warn
moon check --target native --deny-warn
moon fmt --check

# 2. 显式多目标构建与完整测试套件（46 项测试）
moon build --target wasm
moon build --target wasm-gc
moon build --target js
moon test --target wasm
moon test --target wasm-gc
moon test --target js

# 3. 运行 Wasm Release 基准测试（5 项基准）
moon bench --target wasm --release

# 4. 运行内置 5 组固定样例演示
moon run cmd/main

# 5. 运行自定义输入端到端演示（评委/开发者可替换为任意文本或 JSON）
moon run cmd/main -- --text "订单号 2026122800001001，数电票 2444 2000 0001 2345 6789，手机 138 1234 5678"
moon run cmd/main -- --json '{"order_no":"2026122800001001","phone":"138 1234 5678","token":"demo_secret"}'
```

---

## 验证闭环、准确率评估与基准实测 / Verification, Evaluation & Benchmarks

### 1. 准确性、误报抑制与跨模型复核记录（v0.3.0 → v0.4.0）

本项目建立了「跨目标单测 + 319 组人民币结构化往返（含 `Int64.min_value` / `max_value`）+ 独立校验和基准向量 + 跨模型对抗审计回归」验证闭环：

| 验证项 | 测试规模与方法 | v0.4.0 实测结果（`wasm` / `wasm-gc` / `js`） |
| :--- | :--- | :--- |
| **内置 11 类实体召回与无损还原** | 混合报销语料（含分组手机/数电票/Amex 4-6-5/扩展新能源车牌/句末 IPv4） | **11/11 (100%)** 召回，**100%** 可逆还原 |
| **畸形负样本零误报测试** | `0000000000000000`、`a..b@example.org`、`1.2.3.4.5`、`京ABCDEF`、`+13812345678`、`110000200001010019` | **0 误报**（`110000...` 不再匹配身份证） |
| **16 位日期型订单号压测** | 1,000 条 `订单号 2026122800001000..1999` | `Verified` 银行卡误报：**0/1000**（v0.3.0 为 100/1000） |
| **20 位日期型订单号压测** | 1,000 条 `订单号 26122800000000001000..1999` | `Verified` 数电票误报：**0/1000**（v0.3.0 为 1,000/1000） |
| **独立校验和算法对照向量** | 1,024 组独立生成向量（GB 11643 / GB 32100 / GB 11714 / Luhn） | **4/4 测试组全部通过**（三目标一致） |
| **独立跨模型评审回归集** | 42 项严格审查用例（A01–A16 业务标准与可逆性、B01–B20 严格策略、C01–C05 对照、D01 统计） | **42/42 全部通过**（v0.3.0 仅 7/42，修复 35 项后全绿） |

> 典型缺陷捕获与修复记录：独立跨模型评审在 v0.3.0 中暴露了数电票顺序码切片少取 1 位（STA 2024-11 号公告第 4 条）、12 位增值税电专/通行费后缀 `12`/`13` 颠倒、10 位历史发票代码年份固定加 2000、`Int64.min_value` 人民币反向解析溢出与重复/逆序单位漏拦、国家级 USCC `100000` 拒收、JSON 含引号值纯文本还原破坏语法、原文 `<EMAIL_1>` 字面占位符碰撞、敏感键数组/数值子树漏脱敏与审计泄露动态键名、以及风险综合评级与 `should_block` 语义分歧。以上缺陷已于 v0.4.0 全部修复并固化为正式回归测试。

### 2. Wasm Release 基准测试实测（`moon bench --target wasm --release`）

| Benchmark | Mean Latency (mean ± σ) | Range (min … max) | 覆盖场景 |
| :--- | :---: | :---: | :--- |
| `validators_bundle` | **8.45 µs** ± 1.91 µs | 6.45 µs … 11.66 µs | 身份证 + 统一社会信用代码 + 20 位全电发票联合校验 |
| `rmb_roundtrip` | **2.39 µs** ± 85.59 ns | 2.29 µs … 2.56 µs | `Int64` 人民币分 → 财务大写 → 无损还原 |
| `scan_enterprise_prompt` | **467.62 µs** ± 26.57 µs | 434.44 µs … 512.91 µs | 全部 **11 类内置敏感实体** 中文企业报销提示词扫描 |
| `vault_redact_restore` | **161.03 µs** ± 7.68 µs | 151.33 µs … 170.82 µs | LLM 可逆占位符脱敏 + 本地还原完整闭环 |
| `jsonl_stream_redact` | **199.80 µs** ± 24.07 µs | 180.35 µs … 246.52 µs | 3 行 JSONL 日志流 AST 递归脱敏 |

### 3. 支持与不支持边界声明 / Scope & Limitations

| 维度 | 当前支持 / Supported | 已知限制与不承诺范围 / Not Supported |
| :--- | :--- | :--- |
| **校验性质** | 依据公开国标/税局/ISO 编码规则与数学校验和做离线校验 | 不提供联网真伪查验（公安身份认证、税务底账查验、银联发卡行实盘查询） |
| **身份证出生日期与区划** | 公历 1900–2099 精确闰年校验 + 34 省码 + 拒收 `xx0000`（港澳台居住证除外） | 零 IO 纯函数库不读系统时钟（拒收未来日期请由调用方结合当前日期判断）；未内置 3,000+ 县级历史区划变动表 |
| **固话格式** | `finance.is_valid_cn_landline` 同时支持 `02158881234` 与 `021-58881234` | `scanner` 自由文本扫描刻意要求带 `-` 分隔符，避免把 0 开头的纯数字编号误判为固话 |
| **偏移量单位** | `Finding.start_char` / `end_char` / `line` / `column` 按 **Unicode 标量值（码点）** 计数 | 不等价于 JavaScript UTF-16 code unit 索引（包含 Emoji 等补充平面字符时需按码点切片） |
| **脱敏数据保留与哈希** | `audit_markdown()` / `audit_json()` 严格零原文、零动态 JSON 键名；`export_json`/`import_json` 持久化占位符表（可传 `policy~` 恢复扫描策略） | `RedactResult.findings` 保留原文供调用方审计定位；`HashPseudonym` 使用非密码学 FNV-1a-64，不承诺密码学不可逆假名化（RFC 9923）；`redact_jsonl` 为全量内存逐行处理而非流式 IO |
| **合规风险评分** | `assess_risk` 提供 0–100 启发式风险提示评分与统一门禁判断 | 权重（35/18/8）为工具内置规则，不替代《个人信息保护法》法定影响评估 |

### Multi-Target Support

| Target | `moon check --deny-warn` | `moon build` | `moon test` | Notes |
| :--- | :---: | :---: | :---: | :--- |
| `wasm` | Pass | Pass | Pass (46/46) | Zero external dependencies |
| `wasm-gc` | Pass | Pass | Pass (46/46) | Ideal for browser / edge Wasm guardrails |
| `js` | Pass | Pass | Pass (46/46) | Ready for Node.js & web frontends |
| `native` | Pass | Requires host C compiler | Requires host C compiler | Pure MoonBit core (static check verified in CI; local Windows machine has no C compiler) |

---

## 项目结构 / Project Structure

```text
cnshield/
├── moon.mod                      # Module manifest (Apache-2.0, zero external deps)
├── moon.pkg                      # Root facade package config
├── cnshield.mbt                  # Top-level ergonomic facade API
├── cnshield_test.mbt             # End-to-end integration, RMB property & 11-category evaluation harness
├── cnshield_bench_test.mbt       # 5-suite Wasm release benchmarks
├── pkg.generated.mbti            # Generated public interface snapshot
├── cnid/                         # GB 11643-1999 Resident ID + GB/T 2260 regions
├── uscc/                         # GB 32100-2015 USCC + GB 11714-1997 Org Code
├── finance/                      # ISO 7812 Bank Card, PBOC RMB Int64, STA 数电票/VAT Invoice, CN Phone/Plate
├── scanner/                      # Zero-regex deterministic 11-category PII & secret scanner
├── vault/                        # Reversible LLM vault, JSON-AST & strict JSONL redactor, risk gate, zero-leak audit
├── cmd/main/                     # Runnable CLI demo (`moon run cmd/main` + `--json` / `--text`)
├── .github/workflows/ci.yml      # Cross-OS CI (Ubuntu/macOS/Windows: check, fmt, build, test, demo, bench)
├── CHANGELOG.md                  # Release notes & version history
└── LICENSE                       # Apache License 2.0
```

---

## 原创性与标准依据声明 / Originality & Standards Attribution

本项目为 **100% 原创纯 MoonBit 实现**，未移植或复制任何第三方代码库，依据以下公开国家与国际技术规范独立编写：

- **GB 11643-1999**：《公民身份号码》与 ISO 7064:1983 MOD 11-2 校验算法
- **GB/T 2260**：《中华人民共和国行政区划代码》省级编码
- **GB 32100-2015**：《法人和其他组织统一社会信用代码编码规则》及国务院国家级 `100000` 登记机关规范
- **GB 11714-1997**：《全国组织机构代码编制规则》
- **ISO/IEC 7812**：银行卡标识号（BIN）与 Luhn Mod-10 校验算法
- **中国人民银行《支付结算办法》**：人民币财务大写书写规范
- **国家税务总局 2024 年第 11 号公告及历史发票编码规则**：20 位全电发票（数电票）与 10/12 位增值税发票代码规范

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
