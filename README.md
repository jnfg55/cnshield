# CNShield (`jnfg55/cnshield`)

[![CI](https://github.com/jnfg55/cnshield/actions/workflows/ci.yml/badge.svg)](https://github.com/jnfg55/cnshield/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![MoonBit](https://img.shields.io/badge/MoonBit-1.0--rc3-purple.svg)](https://www.moonbitlang.com/)
[![Targets](https://img.shields.io/badge/Targets-wasm%20%7C%20wasm--gc%20%7C%20js%20%7C%20native-brightgreen.svg)](#multi-target-support)

**纯 MoonBit 编写的中国国家标准合规校验引擎、零正则敏感数据扫描器与 LLM / AI Agent 可逆脱敏保险库。**

*Pure-MoonBit Chinese national standards validator (GB 11643 / GB 32100 / GB 11714 / ISO 7812 / PBOC RMB), zero-regex deterministic PII & secret scanner, and reversible LLM prompt redaction vault.*

---

## 为什么做 CNShield？ / Why CNShield?

在《个人信息保护法》（PIPL）、《数据安全法》以及 AI Agent / LLM 应用全面落地的背景下，中国开发者在调用大模型、处理财务/报销单据、记录系统日志时面临两大痛点：

1. **普通正则脱敏误报极高**：随意将 18 位订单号误判为身份证号、把 16 位流水号误判为银行卡号，因为缺乏**国标数学校验算法**（ISO 7064 MOD 11-2、GB 32100 MOD 31、ISO 7812 Luhn）与上下文边界约束。
2. **单向 `***` 掩码会破坏大模型工作流**：将敏感数据直接打码后发给 LLM，模型回复时无法还原真实业务字段；而**可逆语义占位符保险库（Reversible Token Vault）**允许在本地 Wasm/JS/Native 沙箱内将敏感字段替换为 `<CN_ID_1>`、`<CN_USCC_1>`、`<BANK_CARD_1>` 等确定性语义占位符，待 LLM 回复后在本地精确还原，同时自动拦截模型幻觉伪造的未知占位符（如 `<CN_ID_99>`）。

`CNShield` **零第三方依赖**（仅依赖 `moonbitlang/core`），一套纯 MoonBit 代码同时编译到 `wasm`、`wasm-gc`、`js` 与 `native`，可直接嵌入浏览器端 Wasm 沙箱、边缘网关、Node.js 或 CLI 流水线，实现**敏感数据不出端**。

---

## 架构设计 / Architecture

```mermaid
flowchart TD
    Input["Raw Text / Multi-Turn Prompt / JSON Payload"] --> Scanner["scanner: Zero-Regex Deterministic Lexical Scanner"]
    Scanner --> CNID["cnid: GB 11643-1999 & GB/T 2260"]
    Scanner --> USCC["uscc: GB 32100-2015 & GB 11714-1997"]
    Scanner --> Finance["finance: ISO 7812 Luhn, RMB Uppercase, CN Mobile/Landline/Plate"]
    Scanner --> Tech["Built-in Tech Detectors: Email, IPv4, JWT, Cloud/AI API Keys, Custom Rules"]
    CNID --> Resolve["Overlap & Priority Resolver + Exact Line/Column Spans"]
    USCC --> Resolve
    Finance --> Resolve
    Tech --> Resolve
    Resolve --> Vault["vault: RedactionVault"]
    Vault --> Mode1["ReversibleToken (<CN_ID_1>) + Local Restore + Hallucination Guard"]
    Vault --> Mode2["PartialMask / CategoryTag / Keyed HashPseudonym"]
    Vault --> JsonAST["Structured JSON AST Redactor (PII + Sensitive Keys)"]
    Vault --> Audit["Zero-Leak Compliance Audit Reports (Markdown & JSON)"]
```

---

## 核心特性与标准覆盖 / Features & Standards Matrix

| 模块 / Package | 覆盖标准或能力 / Standards & Capabilities | 数学校验 / 验证机制 |
| :--- | :--- | :--- |
| **`cnid`** | **GB 11643-1999** 公民身份号码、**GB/T 2260** 34 个省级行政区划、一代 15 位身份证升 18 位（含公安部 `996–999` 百岁老人规则） | ISO 7064:1983 MOD 11-2 加权校验 + 精确公历闰年（含世纪闰年）日期校验 |
| **`uscc`** | **GB 32100-2015** 统一社会信用代码（12 类登记管理部门 + 细分机构类别解析）、**GB 11714-1997** 9 位组织机构代码 | Base-31 排除 `I/O/Z/S/V` 字符集 + MOD 31 校验 + GB 11714 MOD 11 校验 |
| **`finance`** | **ISO/IEC 7812** 银行卡号 + BIN 卡组织识别（银联/Visa/Mastercard/Amex/JCB）；**PBOC 人民币财务大写双向精确转换**（`Int64` 分整数无浮点误差）；**国家税务总局 20 位全电发票（数电票）与 10/12 位增值税发票代码解析校验**；中国手机号（含运营商识别）、区号固话、普通7位与新能源8位车牌 | Luhn Mod-10 + `rmb_to_upper` ↔ `upper_to_cents` 双向可逆验证 + 省级税局与开具通道结构化校验 |
| **`scanner`** | 零正则依赖、线性扫描 **11 类敏感实体**（身份证、税号/USCC、银行卡、手机号、固话、车牌、邮箱、IPv4、JWT、OpenAI/Anthropic/GitHub/AWS/阿里云/腾讯云/Slack 密钥、用户自定义前缀规则） | 词边界守卫 + 校验和置信度分级（`Verified` / `Heuristic`）+ 最长高优无重叠消歧 + 精确 `Line:Col` 定位 |
| **`vault`** | **4 种脱敏模式**（`ReversibleToken` / `PartialMask` / `CategoryTag` / `HashPseudonym`）、**多轮对话批量一致脱敏/还原**（`redact_messages` / `restore_messages`）、JSON 持久化导入导出、**结构化 JSON AST 与 JSONL 日志流逐行脱敏**、**PIPL 合规风险评分门禁**（`assess_risk`）与**零泄露合规审计报告**（Markdown & JSON） | 还原阶段自动检测 LLM 幻觉占位符（`unknown_tokens`）；异常 JSONL 行安全降级纯文本脱敏；审计报告严禁输出原文 |
| **`cnshield` + `cmd/main`** | 简洁根门面 API + 端到端可运行 CLI 演示程序 | 覆盖全链路真实场景演示 |

---

## 快速开始 / Quick Start

### 安装方式 / Installation (`mooncakes.io`)

```bash
moon add jnfg55/cnshield
```

### 环境要求 / Prerequisites
- [MoonBit Toolchain](https://www.moonbitlang.com/download/)（本仓库在 `moonc v1.0.0-rc3` / `moon 0.1.20261218` 下验证通过）

### 构建、检查、基准与运行 / Check, Test, Bench & Run

```bash
# 1. 静态检查与格式化校验（零警告门禁）
moon check --deny-warn
moon fmt --check

# 2. 运行完整跨目标测试套件（42 项测试）
moon test --target wasm
moon test --target wasm-gc
moon test --target js

# 3. 运行 Wasm Release 基准测试（5 项基准）
moon bench --target wasm --release

# 4. 运行端到端交互式 CLI 演示程序（5 大场景）
moon run cmd/main
```

### Wasm Release 基准测试实测数据 / Benchmark Results (`moon bench --target wasm --release`)

| Benchmark | Mean Latency (mean ± σ) | Range (min … max) | 覆盖场景 |
| :--- | :---: | :---: | :--- |
| `validators_bundle` | **6.97 µs** ± 404.6 ns | 6.46 µs … 7.53 µs | 身份证 + 统一社会信用代码 + 20 位全电发票联合校验 |
| `rmb_roundtrip` | **2.58 µs** ± 130.1 ns | 2.43 µs … 2.79 µs | `Int64` 人民币分 → 财务大写 → 无损还原 |
| `scan_enterprise_prompt` | **356.40 µs** ± 13.0 µs | 335.0 µs … 374.2 µs | 12 类敏感实体中文企业提示词全量扫描 |
| `vault_redact_restore` | **173.33 µs** ± 11.8 µs | 160.3 µs … 197.2 µs | LLM 可逆占位符脱敏 + 本地还原完整闭环 |
| `jsonl_stream_redact` | **148.77 µs** ± 10.4 µs | 134.9 µs … 163.7 µs | 3 行 JSONL 日志流 AST 递归脱敏 |

### 验证闭环与缺陷拦截记录 / Verification Harness & Defect Prevention

本项目构建了「跨目标单测（`wasm` / `wasm-gc` / `js`）+ 200 组穷举属性往返测试 + Wasm Release 基准测试 + 跨三系统 GitHub Actions CI + 独立代码审查」验证闭环，开发期实际拦截并固化回归测试的典型缺陷包括：

1. **车牌扫描边界过消费**：修复前 `try_scan_license_plate` 会吞入右侧空格，通过回归单测捕获并紧缩边界（`34b029a`）。
2. **Markdown 审计表竖线转义**：防止异常详情文本中的 `|` 破坏合规报告表格结构（`34b029a`）。
3. **JSON 通用 `"token"` 键漏拦截**：集成测试捕获默认敏感键仅含 `access_token`/`refresh_token` 而遗漏通用 `"token"` 字段，已补齐并加固回归测试（`ba20dda`）。
4. **10 位 vs 12 位增值税发票代码省码位移差异**：对照税务总局编码规则纠正 10 位专票代码前 2 位省码与第 5–6 位年份定位（`28be13b`）。

### Multi-Target Support

| Target | `moon check --deny-warn` | `moon test` | Notes |
| :--- | :---: | :---: | :--- |
| `wasm` | Pass | Pass | Zero external dependencies |
| `wasm-gc` | Pass | Pass | Ideal for browser / Wasm edge guardrails |
| `js` | Pass | Pass | Ready for Node.js & web frontends |
| `native` | Pass | Supported (requires C compiler on host) | Pure MoonBit core |

---

## API 使用示例 / Usage Examples

### 1. 国标合规校验与人民币大写互转 / Standards Validation & RMB Conversion

```moonbit
// GB 11643-1999 居民身份证解析
let id = @cnshield.parse_id("11010519491231002X").unwrap()
// id.province_name == "北京市", id.birth_year == 1949, id.gender == @cnid.Female

// 一代 15 位身份证升级为 18 位
let upgraded = @cnshield.upgrade_id_15_to_18("110105491231002").unwrap()
// upgraded.normalized == "11010519491231002X"

// GB 32100-2015 统一社会信用代码解析
let uscc = @cnshield.parse_uscc("91440300708461136T").unwrap()
// uscc.province_name == "广东省", uscc.category_name == "企业"

// 精确 Int64 分 -> 人民币财务大写 -> 双向还原
let upper = @cnshield.rmb_to_upper(1234567L) // "壹万贰仟叁佰肆拾伍元陆角柒分"
let cents = @cnshield.upper_to_cents(upper).unwrap() // 1234567L
```

### 2. LLM / AI Agent 可逆脱敏保险库 / Reversible LLM Prompt Vault

```moonbit
let vault = @cnshield.new_vault(mode=@vault.ReversibleToken)

// 发送给大模型前本地脱敏（相同敏感值自动复用同一占位符）
let red = vault.redact("请核对客户 11010519491231002X 手机 13812345678 的报销单")
// red.redacted_text => "请核对客户 <CN_ID_1> 手机 <CN_PHONE_1> 的报销单"

// 收到大模型回复后本地精确还原，并自动捕获模型幻觉占位符
let restored = vault.restore("已通过 <CN_ID_1> 审批，请通知 <CN_PHONE_1>（异常：<CN_ID_99>）")
// restored.restored_text  => "已通过 11010519491231002X 审批，请通知 13812345678（异常：<CN_ID_99>）"
// restored.unknown_tokens => ["<CN_ID_99>"]

// 导出零泄露合规审计报告（仅含掩码预览，绝不输出原文）
let report_md = vault.audit_markdown()
```

### 3. 结构化 JSON 脱敏 / Structured JSON AST Redaction

```moonbit
let vault = @cnshield.new_vault(mode=@vault.PartialMask)
let cleaned = vault.redact_json(
  "{\"user\":{\"id\":\"11010519491231002X\"},\"auth\":{\"db_password\":\"Secret123!\"}}"
).unwrap()
// 输出严格合法的 JSON，同时拦截 PII 值与敏感键名（password/secret/token/api_key/...）
```

---

## 项目结构 / Project Structure

```text
cnshield/
├── moon.mod                      # Module manifest (Apache-2.0, zero external deps)
├── moon.pkg                      # Root facade package config
├── cnshield.mbt                  # Top-level ergonomic facade API
├── cnshield_test.mbt             # End-to-end integration & property tests
├── pkg.generated.mbti            # Generated public interface snapshot
├── cnid/                         # GB 11643-1999 Resident ID + GB/T 2260 regions
├── uscc/                         # GB 32100-2015 USCC + GB 11714-1997 Org Code
├── finance/                      # ISO 7812 Bank Card, PBOC RMB Uppercase, 数电票/VAT Invoice, CN Mobile/Landline/Plate
├── scanner/                      # Zero-regex deterministic 11-category PII & secret scanner
├── vault/                        # Reversible LLM vault, multi-turn chat & JSONL stream redactor, PIPL risk gate, audit reports
├── cmd/main/                     # Runnable CLI demonstration binary (`moon run cmd/main`)
├── .github/workflows/ci.yml      # Cross-OS CI (Ubuntu/macOS/Windows: check, fmt, test, demo)
├── CHANGELOG.md                  # Release notes & version history
└── LICENSE                       # Apache License 2.0
```

---

## 原创性与标准依据声明 / Originality & Standards Attribution

本项目为 **100% 原创纯 MoonBit 实现**，未移植或复制任何第三方代码库，仅依据以下公开国家与国际技术规范编写：

- **GB 11643-1999**：《公民身份号码》与 ISO 7064:1983 MOD 11-2 校验算法
- **GB/T 2260**：《中华人民共和国行政区划代码》省级编码
- **GB 32100-2015**：《法人和其他组织统一社会信用代码编码规则》
- **GB 11714-1997**：《全国组织机构代码编制规则》
- **ISO/IEC 7812**：银行卡标识号（BIN）与 Luhn Mod-10 校验算法
- **中国人民银行《支付结算办法》**：人民币财务大写书写规范
- **国家税务总局电子发票编码规则**：20 位全面数字化电子发票（数电票）与 10/12 位增值税发票代码规范

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
