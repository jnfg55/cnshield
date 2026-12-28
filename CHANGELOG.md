# Changelog

All notable changes to **CNShield (`jnfg55/cnshield`)** are documented in this file.

## [0.4.0] - 2026-12-28

### Fixed
- **STA Invoices (`finance/invoice.mbt`)**:
  - Aligned 20-digit Fully Digitalized E-Invoice (`数电票`) sequence slicing with STA Announcement 2024 No. 11 Art. 4 (`digits[5:20]`, full 15-digit sequence) and fixed zero-sequence validation.
  - Corrected 12-digit VAT invoice suffix classification (`11` = Electronic General, `12` = Electronic Toll, `13` = Electronic Special, `04/05` = Paper General, `06/07` = Roll General; unknown suffixes now return `Err(InvalidVatKind)` and leading digit must be `'0'`).
  - Fixed 10-digit legacy VAT invoice edition year mapping (`94..99` -> `1994..1999`, `00..49` -> `2000..2049`, matching 1995 legacy specimens).
- **RMB Uppercase (`finance/rmb.mbt`)**:
  - Fixed `Int64.min_value` (`-9223372036854775808L`) round-trip overflow in `upper_to_cents`.
  - Enforced strict descending small (`仟 > 佰 > 拾`) and large (`京 > 兆 > 亿 > 万`) unit grammar, rejecting duplicate/out-of-order units, empty yuan sections, and trailing fractional zeros.
- **USCC, CNID, Bank Card & License Plates (`uscc/`, `cnid/`, `finance/`)**:
  - Added national registration authority area code `100000` (`国家级登记机关`) and rural/urban committee categories `54` (`村民委员会`) / `55` (`居民委员会`) in `uscc`, plus linked embedded GB 11714 organization code validation.
  - Rejected provincial-only `xx0000` resident IDs in `cnid` (preserving HMT residence permits `810000/820000/830000`).
  - Rejected degenerate all-same-digit cards (e.g. `0000000000000000`) in `parse_bank_card`/`is_valid_bank_card`, bare `+1...` non-`+86` mobiles, and 5-letter civilian license plates (`京ABCDEF`); expanded NEV plate letter prefixes (`D/A/B/C/E/F/G/H/J/K`).
- **Scanner (`scanner/scanner.mbt`)**:
  - Unified scanning parity for space/hyphen-grouped mobiles (`138 1234 5678`), compact `86` prefixes (`8613812345678`), 5×4 grouped 20-digit e-invoices, 4-6-5 Amex cards, sentence-ending IPv4 periods (`192.0.2.1.`), and RFC email local-part dot validation (`a..b@...` rejected, `_qa@...` accepted).
  - Preserved maximum overlapped candidate risk on greedy span resolution (e.g., card-like email local-part stays `Critical`).
  - Eliminated synthetic date-order `Verified` false positives (`0/1000` 16-digit cards & `0/1000` 20-digit e-invoices) via order-context disambiguation and `Heuristic` confidence for checksum-free e-invoices.
- **Vault, JSON AST, JSONL & Risk Gate (`vault/`)**:
  - Added JSON-AST structural restoration (`restore_json`, invoked automatically by `restore` on valid JSON) so escaped quotes and control characters round-trip into strictly valid JSON.
  - Protected literal `<TAG_N>` text in raw input from placeholder collisions, enabled lowercase custom tag restoration, made custom sensitive key matching case-symmetric, extended sensitive-key redaction to numeric/boolean/array/object subtrees, and removed dynamic JSON key names from audit reports.
  - Added `strict~ : Bool = true` to `redact_jsonl` / `redact_jsonl_once` (quarantining malformed lines by default) and fixed trailing EOF newline empty-line double-counting.
  - Aligned `assess_risk`'s `should_block` with aggregate `verdict` and added optional `policy~` parameter to `RedactionVault::import_json`.

### Added
- **`cmd/main`**: Updated to v0.4.0 with custom CLI input support (`--json <JSON>` / `--text <TEXT>`) for interactive end-to-end verification.
- **`cnshield_test.mbt`**: Added formal 11-category recall, negative-control, and 2,000-order false-positive suppression evaluation harness.
- **`.github/workflows/ci.yml`**: Added explicit `moon build` across `wasm`/`wasm-gc`/`js`, `moon check --target native --deny-warn`, and custom CLI input checks.
- **`README.md`**: Added MoonBit ecosystem positioning comparison, explicit support/non-support boundary matrix, external `moon.pkg` import snippet, fresh v0.4.0 benchmarks, and independent cross-audit regression log.

## [0.3.0] - 2026-12-28

### Added
- **`scanner` & `vault` (`CnDigitalInvoice`)**: Integrated 20-digit China Fully Digitalized E-Invoice (`数电票`) auto-detection, `<CN_INVOICE_N>` reversible vault placeholder round-trip, and format-preserving masking (`264420**********6789`).
- **`cnshield_bench_test.mbt`**: Added 5-suite MoonBit Wasm release benchmarks (`moon bench --target wasm --release`) covering validators, RMB round-trip, enterprise prompt scanning, vault redact/restore, and JSONL stream redaction.
- **`README.md`**: Added `moon add jnfg55/cnshield` install instructions, measured Wasm benchmark table, and Verification Harness defect-prevention log.

### Changed
- Aligned package module scope from `cnshield/cnshield` to `jnfg55/cnshield` for official `mooncakes.io` publication (`moon publish`).
- Added Wasm release benchmark build verification to cross-OS GitHub Actions CI.

## [0.2.0] - 2026-12-28

### Added
- **`finance/invoice.mbt`**: China 20-digit Fully Digitalized E-Invoice (`数电票`) parser/validator (`parse_digital_invoice`, `is_valid_digital_invoice`), legacy 10-digit & 12-digit VAT invoice code parser (`parse_vat_invoice_code`), 8-digit VAT serial validator (`is_valid_vat_invoice_no`), and format-preserving masker (`mask_invoice_no`).
- **`vault/batch.mbt`**: Multi-turn LLM chat transcript batch redaction & restoration (`redact_messages`, `restore_messages`), line-by-line JSONL redactor (`redact_jsonl`), and risk advisory gate (`assess_risk`).
- **`cmd/main`**: Added Demo 5 showcasing e-invoice validation, multi-turn chat guardrail, risk scoring, and JSONL redaction.

### Fixed
- **`vault/json_redact.mbt`**: Added standalone `"token"` to `default_sensitive_keys()`.

## [0.1.0] - 2026-12-27

### Added
- Initial pure-MoonBit release with zero external dependencies across `wasm`, `wasm-gc`, `js`, and `native`.
- Core packages: `cnid`, `uscc`, `finance`, `scanner`, `vault`, and runnable CLI demo.
