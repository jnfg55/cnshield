///|
/// Strategy used to replace detected sensitive values.
#derive(Eq, Debug)
pub(all) enum RedactMode {
  /// Replace with reversible session placeholders such as `<CN_ID_1>`, `<BANK_CARD_1>`.
  ReversibleToken
  /// Replace with format-preserving compliance masks such as `110105********002X`.
  PartialMask
  /// Replace with irreversible category tags such as `[REDACTED:CN_ID]`.
  CategoryTag
  /// Replace with deterministic keyed 64-bit FNV-1a pseudonyms `<CN_ID#a1b2c3d4e5f60718>`.
  HashPseudonym(String)
}

///|
/// Single reversible mapping entry stored inside a `RedactionVault`.
#derive(Eq, Debug)
pub(all) struct VaultEntry {
  placeholder : String
  kind : @scanner.EntityKind
  original : String
  masked_preview : String
}

///|
/// Output of a text redaction pass.
#derive(Eq, Debug)
pub(all) struct RedactResult {
  redacted_text : String
  findings : Array[@scanner.Finding]
  replaced_count : Int32
}

///|
/// Output of restoring reversible placeholders in LLM/downstream text.
#derive(Eq, Debug)
pub(all) struct RestoreResult {
  restored_text : String
  restored_count : Int32
  /// Placeholders matching `<TAG_N>` found in output that do not exist in the vault
  /// (useful for detecting LLM hallucinated tokens).
  unknown_tokens : Array[String]
}

///|
/// Session-scoped redaction and reversible restoration vault.
pub struct RedactionVault {
  mode : RedactMode
  policy : @scanner.ScanPolicy
  priv value_to_token : Map[String, String]
  priv token_to_value : Map[String, String]
  priv reserved_literals : Map[String, Bool]
  priv counters : Map[String, Int32]
  priv entries : Array[VaultEntry]
  priv all_findings : Array[@scanner.Finding]
}

///|
/// Create a new `RedactionVault` with optional redaction mode and scan policy.
pub fn RedactionVault::new(
  mode~ : RedactMode = ReversibleToken,
  policy~ : @scanner.ScanPolicy = @scanner.ScanPolicy::default(),
) -> RedactionVault {
  {
    mode,
    policy,
    value_to_token: Map([]),
    token_to_value: Map([]),
    reserved_literals: Map([]),
    counters: Map([]),
    entries: [],
    all_findings: [],
  }
}

///|
/// Return the number of unique reversible entries stored in the vault.
pub fn RedactionVault::entry_count(self : RedactionVault) -> Int32 {
  self.entries.length()
}

///|
/// Return a shallow copy of stored vault entries.
pub fn RedactionVault::entries(self : RedactionVault) -> Array[VaultEntry] {
  self.entries.copy()
}

///|
/// Return a shallow copy of all findings accumulated across redaction calls.
pub fn RedactionVault::findings(
  self : RedactionVault,
) -> Array[@scanner.Finding] {
  self.all_findings.copy()
}

///|
fn fnv1a_64_hex(salt : String, value : String) -> String {
  let mut hash : UInt64 = 14695981039346656037UL
  let prime : UInt64 = 1099511628211UL
  fn feed(s : String) -> Unit {
    for c in s.iter() {
      let code = c.to_int().to_uint64()
      hash = (hash ^ (code & 0xFFUL)) * prime
      if code > 0xFFUL {
        hash = (hash ^ ((code >> 8) & 0xFFUL)) * prime
        hash = (hash ^ ((code >> 16) & 0xFFUL)) * prime
      }
    }
  }

  feed(salt)
  hash = (hash ^ 0x1FUL) * prime
  feed(value)
  let hex_chars : FixedArray[Char] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
  ]
  let buf = StringBuilder(capacity=16)
  for shift = 60; shift >= 0; shift = shift - 4 {
    let nibble = ((hash >> shift) & 0xFUL).to_int()
    buf.write_char(hex_chars[nibble])
  }
  buf.to_string()
}

///|
fn mask_email(raw : String) -> String {
  match raw.find("@") {
    Some(at_idx) => {
      let cs = raw.iter().collect()
      let buf = StringBuilder(capacity=cs.length())
      if at_idx > 0 {
        buf.write_char(cs[0])
      }
      buf.write_string("***")
      for i = at_idx; i < cs.length(); i = i + 1 {
        buf.write_char(cs[i])
      }
      buf.to_string()
    }
    None => "***"
  }
}

///|
fn mask_ipv4(raw : String) -> String {
  let parts : Array[StringView] = raw.split(".").collect()
  if parts.length() == 4 {
    parts[0].to_owned() + "." + parts[1].to_owned() + ".*.*"
  } else {
    "*.*.*.*"
  }
}

///|
fn mask_landline(raw : String) -> String {
  let cs = raw.iter().collect()
  match raw.find("-") {
    Some(dash) => {
      let buf = StringBuilder(capacity=cs.length())
      for i = 0; i <= dash; i = i + 1 {
        buf.write_char(cs[i])
      }
      let local_len = cs.length() - dash - 1
      if local_len <= 2 {
        buf.write_string("*".repeat(local_len))
      } else {
        buf.write_string("*".repeat(local_len - 2))
        buf.write_char(cs[cs.length() - 2])
        buf.write_char(cs[cs.length() - 1])
      }
      buf.to_string()
    }
    None => "*".repeat(cs.length())
  }
}

///|
fn mask_plate(raw : String) -> String {
  let cs = raw.iter().collect()
  let n = cs.length()
  if n <= 3 {
    "*".repeat(n)
  } else {
    let buf = StringBuilder(capacity=n)
    buf.write_char(cs[0])
    buf.write_char(cs[1])
    for _i = 2; _i < n - 1; _i = _i + 1 {
      buf.write_char('*')
    }
    buf.write_char(cs[n - 1])
    buf.to_string()
  }
}

///|
fn mask_secret(raw : String) -> String {
  let cs = raw.iter().collect()
  let n = cs.length()
  if n <= 8 {
    "*".repeat(n)
  } else {
    let buf = StringBuilder(capacity=14)
    for i = 0; i < 4; i = i + 1 {
      buf.write_char(cs[i])
    }
    buf.write_string("****")
    for i = n - 4; i < n; i = i + 1 {
      buf.write_char(cs[i])
    }
    buf.to_string()
  }
}

///|
/// Produce a safe, format-preserving masked preview for any entity kind.
pub fn partial_mask(kind : @scanner.EntityKind, value : String) -> String {
  match kind {
    @scanner.CnResidentId => @cnid.mask(value)
    @scanner.CnUscc => @uscc.mask(value)
    @scanner.BankCard => @finance.mask_bank_card(value)
    @scanner.CnDigitalInvoice => @finance.mask_invoice_no(value)
    @scanner.CnMobile => @finance.mask_cn_mobile(value)
    @scanner.CnLandline => mask_landline(value)
    @scanner.CnLicensePlate => mask_plate(value)
    @scanner.Email => mask_email(value)
    @scanner.Ipv4 => mask_ipv4(value)
    @scanner.JwtToken => "eyJ***[JWT]***"
    @scanner.ApiSecret => mask_secret(value)
    @scanner.Custom(_) => mask_secret(value)
  }
}

///|
fn RedactionVault::reserve_existing_literals(
  self : RedactionVault,
  chars : Array[Char],
) -> Unit {
  let n = chars.length()
  let mut i = 0
  while i < n {
    if chars[i] == '<' {
      match try_parse_placeholder_end(chars, i) {
        Some(end) => {
          let lit = String::from_array(chars[i:end])
          if !self.token_to_value.contains(lit) {
            self.reserved_literals.set(lit, true)
          }
          i = end
          continue
        }
        None => ()
      }
    }
    i = i + 1
  }
}

///|
fn RedactionVault::intern_token(
  self : RedactionVault,
  kind : @scanner.EntityKind,
  value : String,
) -> String {
  let tag = @scanner.entity_tag(kind)
  let lookup_key = tag + "\u0000" + value
  match self.value_to_token.get(lookup_key) {
    Some(existing) => existing
    None => {
      let mut next_id = self.counters.get_or_default(tag, 0) + 1
      let mut placeholder = "<" + tag + "_" + next_id.to_string() + ">"
      while self.reserved_literals.contains(placeholder) ||
            self.token_to_value.contains(placeholder) {
        next_id = next_id + 1
        placeholder = "<" + tag + "_" + next_id.to_string() + ">"
      }
      self.counters.set(tag, next_id)
      self.value_to_token.set(lookup_key, placeholder)
      self.token_to_value.set(placeholder, value)
      self.entries.push({
        placeholder,
        kind,
        original: value,
        masked_preview: partial_mask(kind, value),
      })
      placeholder
    }
  }
}

///|
fn RedactionVault::replacement_for(
  self : RedactionVault,
  kind : @scanner.EntityKind,
  value : String,
) -> String {
  match self.mode {
    ReversibleToken => self.intern_token(kind, value)
    PartialMask => partial_mask(kind, value)
    CategoryTag => "[REDACTED:" + @scanner.entity_tag(kind) + "]"
    HashPseudonym(salt) =>
      "<" + @scanner.entity_tag(kind) + "#" + fnv1a_64_hex(salt, value) + ">"
  }
}

///|
/// Scan and redact sensitive entities in `text` according to the vault's mode
/// and policy. Repeated occurrences of the same secret receive the same token
/// in `ReversibleToken` mode.
pub fn RedactionVault::redact(
  self : RedactionVault,
  text : String,
) -> RedactResult {
  let findings = @scanner.scan_with_policy(text, self.policy)
  let chars = text.iter().collect()
  self.reserve_existing_literals(chars)
  if findings.length() == 0 {
    return { redacted_text: text, findings: [], replaced_count: 0, }
  }
  let buf = StringBuilder(capacity=chars.length())
  let mut cursor = 0
  for i = 0; i < findings.length(); i = i + 1 {
    let f = findings[i]
    self.all_findings.push(f)
    for k = cursor; k < f.start_char; k = k + 1 {
      buf.write_char(chars[k])
    }
    buf.write_string(self.replacement_for(f.kind, f.value))
    cursor = f.end_char
  }
  for k = cursor; k < chars.length(); k = k + 1 {
    buf.write_char(chars[k])
  }
  {
    redacted_text: buf.to_string(),
    findings,
    replaced_count: findings.length(),
  }
}

///|
fn is_placeholder_tag_char(c : Char) -> Bool {
  (c >= 'A' && c <= 'Z') ||
  (c >= 'a' && c <= 'z') ||
  (c >= '0' && c <= '9') ||
  c == '_'
}

///|
fn is_ascii_digit(c : Char) -> Bool {
  c >= '0' && c <= '9'
}

///|
fn try_parse_placeholder_end(chars : Array[Char], start : Int32) -> Int32? {
  let n = chars.length()
  if start + 4 >= n || chars[start] != '<' {
    return None
  }
  let mut i = start + 1
  let first = chars[i]
  if !((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z')) {
    return None
  }
  while i < n && is_placeholder_tag_char(chars[i]) {
    i = i + 1
  }
  if i >= n || chars[i] != '>' {
    return None
  }
  // Must end with _<digits> immediately before '>'
  let mut digit_start = i
  while digit_start > start + 1 && is_ascii_digit(chars[digit_start - 1]) {
    digit_start = digit_start - 1
  }
  if digit_start == i || digit_start <= start + 2 {
    return None
  }
  if chars[digit_start - 1] != '_' {
    return None
  }
  Some(i + 1)
}

///|
fn RedactionVault::restore_plain(
  self : RedactionVault,
  text : String,
) -> RestoreResult {
  let chars = text.iter().collect()
  let n = chars.length()
  let buf = StringBuilder(capacity=n)
  let unknown : Array[String] = []
  let mut restored_count = 0
  let mut i = 0
  while i < n {
    if chars[i] == '<' {
      match try_parse_placeholder_end(chars, i) {
        Some(end) => {
          let token = String::from_array(chars[i:end])
          match self.token_to_value.get(token) {
            Some(original) => {
              buf.write_string(original)
              restored_count = restored_count + 1
            }
            None => {
              buf.write_string(token)
              if !self.reserved_literals.contains(token) {
                unknown.push(token)
              }
            }
          }
          i = end
          continue
        }
        None => ()
      }
    }
    buf.write_char(chars[i])
    i = i + 1
  }
  { restored_text: buf.to_string(), restored_count, unknown_tokens: unknown, }
}

///|
fn looks_like_json_container(text : String) -> Bool {
  let cs = text.iter().collect()
  for i = 0; i < cs.length(); i = i + 1 {
    let c = cs[i]
    if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
      continue
    }
    return c == '{' || c == '['
  }
  false
}

///|
/// Restore reversible `<TAG_N>` placeholders in `text` back to their original
/// secrets. When `text` is a valid JSON object/array, string leaves are
/// restored structurally through the JSON AST so quotes and control characters
/// remain valid JSON. Unregistered `<TAG_N>` placeholders are preserved
/// unchanged and reported in `unknown_tokens`.
pub fn RedactionVault::restore(
  self : RedactionVault,
  text : String,
) -> RestoreResult {
  if looks_like_json_container(text) {
    let indent = if text.contains("\n") { 2 } else { 0 }
    match self.restore_json(text, indent~) {
      Ok(res) => return res
      Err(_) => ()
    }
  }
  self.restore_plain(text)
}

///|
fn parse_kind_from_tag(tag : String) -> @scanner.EntityKind {
  match tag {
    "CN_ID" => @scanner.CnResidentId
    "CN_USCC" => @scanner.CnUscc
    "BANK_CARD" => @scanner.BankCard
    "CN_INVOICE" => @scanner.CnDigitalInvoice
    "CN_PHONE" => @scanner.CnMobile
    "CN_LANDLINE" => @scanner.CnLandline
    "CN_PLATE" => @scanner.CnLicensePlate
    "EMAIL" => @scanner.Email
    "IPV4" => @scanner.Ipv4
    "JWT" => @scanner.JwtToken
    "API_KEY" => @scanner.ApiSecret
    other => @scanner.Custom(other)
  }
}

///|
/// Serialize the vault's reversible token table as formatted JSON so multi-turn
/// AI agent pipelines can persist and restore mappings across turns.
pub fn RedactionVault::export_json(self : RedactionVault) -> String {
  let arr : Array[Json] = Array(capacity=self.entries.length())
  for i = 0; i < self.entries.length(); i = i + 1 {
    let e = self.entries[i]
    let obj : Map[String, Json] = Map([])
    obj.set("placeholder", Json::string(e.placeholder))
    obj.set("tag", Json::string(@scanner.entity_tag(e.kind)))
    obj.set("original", Json::string(e.original))
    obj.set("masked_preview", Json::string(e.masked_preview))
    arr.push(Json::object(obj))
  }
  let root : Map[String, Json] = Map([])
  root.set("version", Json::string("1.0"))
  root.set("entries", Json::array(arr))
  Json::object(root).stringify(indent=2)
}

///|
/// Reconstruct a `RedactionVault` (in `ReversibleToken` mode) from JSON
/// previously produced by `export_json`.
///
/// Only the reversible token table and per-tag sequence counters are imported;
/// prior audit findings are intentionally not persisted. Pass `policy` to
/// restore any custom scanning policy used by the session.
pub fn RedactionVault::import_json(
  json_str : String,
  policy~ : @scanner.ScanPolicy = @scanner.ScanPolicy::default(),
) -> Result[RedactionVault, String] {
  let parsed : Result[Json, @json.ParseError] = Ok(@json.parse(json_str)) catch {
    e => Err(e)
  }
  let root = match parsed {
    Ok(v) => v
    Err(e) => return Err("JSON parse error: " + e.to_string())
  }
  guard root is Object(map) else {
    return Err("expected top-level JSON object")
  }
  guard map.get("entries") is Some(Array(items)) else {
    return Err("missing 'entries' array")
  }
  let vault = RedactionVault::new(mode=ReversibleToken, policy~)
  for i = 0; i < items.length(); i = i + 1 {
    guard items[i] is Object(entry_obj) else {
      return Err("entry is not a JSON object")
    }
    guard entry_obj.get("placeholder") is Some(String(placeholder)) else {
      return Err("missing 'placeholder' string")
    }
    guard entry_obj.get("tag") is Some(String(tag)) else {
      return Err("missing 'tag' string")
    }
    guard entry_obj.get("original") is Some(String(original)) else {
      return Err("missing 'original' string")
    }
    let kind = parse_kind_from_tag(tag)
    let preview = match entry_obj.get("masked_preview") {
      Some(String(p)) => p
      _ => partial_mask(kind, original)
    }
    let lookup_key = tag + "\u0000" + original
    vault.value_to_token.set(lookup_key, placeholder)
    vault.token_to_value.set(placeholder, original)
    // Track max sequence ID per tag so sparse imported tables never collide on next allocation.
    let mut parsed_seq = 0
    let pcs = placeholder.iter().collect()
    let mut k = pcs.length() - 2
    let mut mul = 1
    while k >= 0 && is_ascii_digit(pcs[k]) {
      parsed_seq = parsed_seq + (pcs[k].to_int() - '0'.to_int()) * mul
      mul = mul * 10
      k = k - 1
    }
    let cur = vault.counters.get_or_default(tag, 0)
    let next_max = if parsed_seq > cur { parsed_seq } else { cur + 1 }
    vault.counters.set(tag, next_max)
    vault.entries.push({ placeholder, kind, original, masked_preview: preview, })
  }
  Ok(vault)
}
