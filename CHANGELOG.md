# Changelog

All notable changes to **CNShield (`jnfg55/cnshield`)** are documented in this file.

## [0.3.0] - 2026-12-28

### Added
- **`scanner` & `vault` (`CnDigitalInvoice`)**: Integrated 20-digit China Fully Digitalized E-Invoice (`数电票`) auto-detection, `<CN_INVOICE_N>` reversible vault placeholder round-trip, and format-preserving masking (`264420**********6789`).
- **`cnshield_bench_test.mbt`**: Added 5-suite MoonBit Wasm release benchmarks (`moon bench --target wasm --release`) covering validators, RMB round-trip, 12-category prompt scanning, vault redact/restore, and JSONL stream redaction.
- **`README.md`**: Added `moon add jnfg55/cnshield` install instructions, measured Wasm benchmark table, and Verification Harness defect-prevention log.

### Changed
- Aligned package module scope from `cnshield/cnshield` to `jnfg55/cnshield` for official `mooncakes.io` publication (`moon publish`).
- Added Wasm release benchmark build verification to cross-OS GitHub Actions CI.

## [0.2.0] - 2026-12-28

### Added
- **`finance/invoice.mbt`**: China 20-digit Fully Digitalized E-Invoice (`数电票`) parser/validator (`parse_digital_invoice`, `is_valid_digital_invoice`), legacy 10-digit & 12-digit VAT invoice code parser (`parse_vat_invoice_code`), 8-digit VAT serial validator (`is_valid_vat_invoice_no`), and format-preserving masker (`mask_invoice_no`).
- **`vault/batch.mbt`**:
  - Multi-turn LLM chat transcript batch redaction & hallucination-checked restoration (`ChatMessage`, `redact_messages`, `restore_messages`) with cross-turn placeholder consistency.
  - Line-by-line JSONL stream redactor (`redact_jsonl`, `redact_jsonl_once`) with safe plain-text fallback on malformed lines so raw PII never leaks.
  - Deterministic PIPL compliance risk scoring (`0..100`) and gateway allow/block gate (`assess_risk`, `assess_text_risk`, `ComplianceVerdict`, `RiskAssessment`).
- **`cmd/main`**: Added Demo 5 showcasing digitalized e-invoice validation, multi-turn chat guardrail, PIPL risk scoring, and JSONL stream redaction.
- **`README.md`**: Added live GitHub Actions cross-OS CI badge and v0.2.0 API documentation.

### Fixed
- **`vault/json_redact.mbt`**: Added standalone `"token"` to `default_sensitive_keys()` so JSON objects containing generic `"token"` fields are always redacted alongside `"access_token"` / `"refresh_token"`.

## [0.1.0] - 2026-12-27

### Added
- Initial pure-MoonBit release with zero external dependencies across `wasm`, `wasm-gc`, `js`, and `native`.
- Core packages: `cnid` (GB 11643-1999 + GB/T 2260), `uscc` (GB 32100-2015 + GB 11714-1997), `finance` (ISO 7812 Luhn + PBOC RMB uppercase + CN mobile/landline/plate), `scanner` (zero-regex 11-category PII & secret scanner), `vault` (reversible LLM vault, 4 masking modes, JSON AST redactor, zero-leak Markdown/JSON audit reports), and runnable CLI demo.
