///|
/// Validate and parse an 18-digit GB 11643-1999 Resident Identity Number.
pub fn parse_id(input : String) -> Result[@cnid.ResidentId, @cnid.IdError] {
  @cnid.parse(input)
}

///|
/// Return `true` when `input` is a valid GB 11643-1999 Resident ID.
pub fn is_valid_id(input : String) -> Bool {
  @cnid.is_valid(input)
}

///|
/// Upgrade a legacy 15-digit first-generation Chinese ID to 18-digit format.
pub fn upgrade_id_15_to_18(
  id15 : String,
) -> Result[@cnid.ResidentId, @cnid.IdError] {
  @cnid.upgrade_15_to_18(id15)
}

///|
/// Validate and parse an 18-character GB 32100-2015 Unified Social Credit Code.
pub fn parse_uscc(input : String) -> Result[@uscc.Uscc, @uscc.UsccError] {
  @uscc.parse(input)
}

///|
/// Return `true` when `input` is a valid GB 32100-2015 USCC.
pub fn is_valid_uscc(input : String) -> Bool {
  @uscc.is_valid(input)
}

///|
/// Validate and parse a bank card number (ISO/IEC 7812 Luhn + BIN detection).
pub fn parse_bank_card(
  input : String,
) -> Result[@finance.BankCard, @finance.BankCardError] {
  @finance.parse_bank_card(input)
}

///|
/// Return `true` when `input` is a valid Luhn bank card number.
pub fn is_valid_bank_card(input : String) -> Bool {
  @finance.is_valid_bank_card(input)
}

///|
/// Convert exact RMB cents (`Int64`) into standard Chinese financial uppercase.
pub fn rmb_to_upper(cents : Int64) -> String {
  @finance.rmb_to_upper(cents)
}

///|
/// Parse standard Chinese financial uppercase RMB text back into exact cents.
pub fn upper_to_cents(input : String) -> Result[Int64, @finance.RmbError] {
  @finance.upper_to_cents(input)
}

///|
/// Validate and parse a Mainland China mobile phone number.
pub fn parse_cn_mobile(input : String) -> @finance.CnMobile? {
  @finance.parse_cn_mobile(input)
}

///|
/// Validate and parse a Mainland China vehicle license plate (7-char fuel or 8-char NEV).
pub fn parse_cn_license_plate(input : String) -> @finance.CnLicensePlate? {
  @finance.parse_cn_license_plate(input)
}

///|
/// Validate and parse a 20-digit Chinese Fully Digitalized E-Invoice number (数电票).
pub fn parse_digital_invoice(
  input : String,
) -> Result[@finance.DigitalInvoice, @finance.InvoiceError] {
  @finance.parse_digital_invoice(input)
}

///|
/// Return `true` when `input` is a valid 20-digit Chinese digitalized e-invoice number.
pub fn is_valid_digital_invoice(input : String) -> Bool {
  @finance.is_valid_digital_invoice(input)
}

///|
/// Validate and parse a 10-digit or 12-digit Chinese VAT invoice code.
pub fn parse_vat_invoice_code(
  input : String,
) -> Result[@finance.VatInvoiceCode, @finance.InvoiceError] {
  @finance.parse_vat_invoice_code(input)
}

///|
/// Scan text for sensitive Chinese PII and technical secrets using default policy.
pub fn scan(text : String) -> Array[@scanner.Finding] {
  @scanner.scan(text)
}

///|
/// Scan text using a custom `ScanPolicy`.
pub fn scan_with_policy(
  text : String,
  policy : @scanner.ScanPolicy,
) -> Array[@scanner.Finding] {
  @scanner.scan_with_policy(text, policy)
}

///|
/// Construct a new session-scoped `RedactionVault`.
pub fn new_vault(
  mode~ : @vault.RedactMode = @vault.ReversibleToken,
  policy~ : @scanner.ScanPolicy = @scanner.ScanPolicy::default(),
) -> @vault.RedactionVault {
  @vault.RedactionVault::new(mode~, policy~)
}

///|
/// Convenience one-shot redaction helper for stateless pipelines.
pub fn redact_once(
  text : String,
  mode~ : @vault.RedactMode = @vault.PartialMask,
) -> @vault.RedactResult {
  let v = @vault.RedactionVault::new(mode~)
  v.redact(text)
}

///|
/// Convenience one-shot structured JSON redaction helper.
pub fn redact_json_once(
  json_str : String,
  mode~ : @vault.RedactMode = @vault.PartialMask,
) -> Result[String, String] {
  let v = @vault.RedactionVault::new(mode~)
  v.redact_json(json_str)
}

///|
/// Convenience one-shot JSONL stream redaction helper (quarantines malformed
/// lines by default when `strict=true`).
pub fn redact_jsonl_once(
  jsonl : String,
  mode~ : @vault.RedactMode = @vault.PartialMask,
  strict~ : Bool = true,
) -> @vault.JsonlRedactResult {
  let v = @vault.RedactionVault::new(mode~)
  v.redact_jsonl(jsonl, strict~)
}

///|
/// Compute a deterministic PIPL compliance risk assessment over arbitrary text.
pub fn assess_text_risk(
  text : String,
  block_at~ : @scanner.RiskLevel = @scanner.Critical,
) -> @vault.RiskAssessment {
  let v = @vault.RedactionVault::new(mode=@vault.PartialMask)
  let _ = v.redact(text)
  v.assess_risk(block_at~)
}
