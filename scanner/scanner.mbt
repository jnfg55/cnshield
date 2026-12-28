///|
/// Category of sensitive entity detected by the scanner.
#derive(Eq, Debug)
pub(all) enum EntityKind {
  CnResidentId
  CnUscc
  BankCard
  CnDigitalInvoice
  CnMobile
  CnLandline
  CnLicensePlate
  Email
  Ipv4
  JwtToken
  ApiSecret
  Custom(String)
}

///|
/// Severity classification for compliance reporting and policy gating.
#derive(Eq, Debug)
pub(all) enum RiskLevel {
  Critical
  High
  Medium
}

///|
/// Verification strength of a detected finding.
#derive(Eq, Debug)
pub(all) enum Confidence {
  Verified
  Heuristic
}

///|
/// A single detected sensitive span with exact character offsets and location.
#derive(Eq, Debug)
pub(all) struct Finding {
  kind : EntityKind
  value : String
  start_char : Int32
  end_char : Int32
  line : Int32
  column : Int32
  confidence : Confidence
  risk : RiskLevel
  detail : String
}

///|
/// User-defined prefix-based custom sensitive identifier rule.
#derive(Eq, Debug)
pub(all) struct CustomRule {
  tag : String
  prefix : String
  min_body_len : Int32
  max_body_len : Int32
}

///|
/// Configuration controlling which entity categories and rules are scanned.
#derive(Eq, Debug)
pub(all) struct ScanPolicy {
  enable_cn_id : Bool
  enable_uscc : Bool
  enable_bank_card : Bool
  enable_digital_invoice : Bool
  enable_cn_mobile : Bool
  enable_cn_landline : Bool
  enable_license_plate : Bool
  enable_email : Bool
  enable_ipv4 : Bool
  enable_jwt : Bool
  enable_api_secret : Bool
  allowlist : Array[String]
  custom_rules : Array[CustomRule]
}

///|
/// Return the default scan policy with all 11 built-in detectors enabled.
pub fn ScanPolicy::default() -> ScanPolicy {
  {
    enable_cn_id: true,
    enable_uscc: true,
    enable_bank_card: true,
    enable_digital_invoice: true,
    enable_cn_mobile: true,
    enable_cn_landline: true,
    enable_license_plate: true,
    enable_email: true,
    enable_ipv4: true,
    enable_jwt: true,
    enable_api_secret: true,
    allowlist: [],
    custom_rules: [],
  }
}

///|
/// Canonical short uppercase tag for an entity kind (used in placeholders and reports).
pub fn entity_tag(kind : EntityKind) -> String {
  match kind {
    CnResidentId => "CN_ID"
    CnUscc => "CN_USCC"
    BankCard => "BANK_CARD"
    CnDigitalInvoice => "CN_INVOICE"
    CnMobile => "CN_PHONE"
    CnLandline => "CN_LANDLINE"
    CnLicensePlate => "CN_PLATE"
    Email => "EMAIL"
    Ipv4 => "IPV4"
    JwtToken => "JWT"
    ApiSecret => "API_KEY"
    Custom(tag) => tag
  }
}

///|
/// Return the default compliance risk level for an entity kind.
pub fn entity_risk(kind : EntityKind) -> RiskLevel {
  match kind {
    CnResidentId | BankCard | JwtToken | ApiSecret => Critical
    CnUscc | CnDigitalInvoice | CnMobile | Custom(_) => High
    CnLandline | CnLicensePlate | Email | Ipv4 => Medium
  }
}

///|
/// Human-readable string for a risk level.
pub fn risk_label(risk : RiskLevel) -> String {
  match risk {
    Critical => "CRITICAL"
    High => "HIGH"
    Medium => "MEDIUM"
  }
}

///|
/// Human-readable string for a confidence level.
pub fn confidence_label(conf : Confidence) -> String {
  match conf {
    Verified => "VERIFIED"
    Heuristic => "HEURISTIC"
  }
}

///|
fn entity_priority(kind : EntityKind) -> Int32 {
  match kind {
    JwtToken => 110
    ApiSecret => 100
    CnResidentId => 90
    CnUscc => 85
    BankCard => 80
    CnDigitalInvoice => 75
    Email => 70
    CnMobile => 65
    CnLandline => 60
    CnLicensePlate => 55
    Ipv4 => 50
    Custom(_) => 45
  }
}

///|
fn is_digit(c : Char) -> Bool {
  c >= '0' && c <= '9'
}

///|
fn is_ascii_letter(c : Char) -> Bool {
  (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

///|
fn is_ascii_alnum(c : Char) -> Bool {
  is_digit(c) || is_ascii_letter(c)
}

///|
fn is_token_char(c : Char) -> Bool {
  is_ascii_alnum(c) || c == '_' || c == '-'
}

///|
fn is_b64url_char(c : Char) -> Bool {
  is_ascii_alnum(c) || c == '_' || c == '-'
}

///|
fn is_email_local_char(c : Char) -> Bool {
  is_ascii_alnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'
}

///|
fn is_email_domain_char(c : Char) -> Bool {
  is_ascii_alnum(c) || c == '-' || c == '.'
}

///|
fn left_boundary_ok(chars : Array[Char], idx : Int32) -> Bool {
  idx == 0 || !is_ascii_alnum(chars[idx - 1])
}

///|
fn right_boundary_ok(chars : Array[Char], end_idx : Int32) -> Bool {
  end_idx >= chars.length() || !is_ascii_alnum(chars[end_idx])
}

///|
fn starts_with_str(chars : Array[Char], pos : Int32, needle : String) -> Bool {
  let nc = needle.iter().collect()
  if pos + nc.length() > chars.length() {
    return false
  }
  for i = 0; i < nc.length(); i = i + 1 {
    if chars[pos + i] != nc[i] {
      return false
    }
  }
  true
}

///|
fn all_same_digit(s : String) -> Bool {
  let cs = s.iter().collect()
  let mut first : Char? = None
  for i = 0; i < cs.length(); i = i + 1 {
    let c = cs[i]
    if is_digit(c) {
      match first {
        None => first = Some(c)
        Some(f) => if c != f { return false }
      }
    }
  }
  first is Some(_)
}

///|
fn is_allowlisted(allowlist : Array[String], value : String) -> Bool {
  for i = 0; i < allowlist.length(); i = i + 1 {
    if allowlist[i] == value {
      return true
    }
  }
  false
}

///|
fn build_line_col_map(chars : Array[Char]) -> (Array[Int32], Array[Int32]) {
  let n = chars.length()
  let lines : Array[Int32] = Array(capacity=n + 1)
  let cols : Array[Int32] = Array(capacity=n + 1)
  let mut line = 1
  let mut col = 1
  for i = 0; i < n; i = i + 1 {
    lines.push(line)
    cols.push(col)
    if chars[i] == '\n' {
      line = line + 1
      col = 1
    } else {
      col = col + 1
    }
  }
  lines.push(line)
  cols.push(col)
  (lines, cols)
}

///|
fn try_scan_jwt(chars : Array[Char], start : Int32) -> (Int32, String)? {
  if !left_boundary_ok(chars, start) {
    return None
  }
  if !starts_with_str(chars, start, "eyJ") {
    return None
  }
  let n = chars.length()
  let mut i = start
  let mut seg1_len = 0
  while i < n && is_b64url_char(chars[i]) {
    seg1_len = seg1_len + 1
    i = i + 1
  }
  if seg1_len < 10 || i >= n || chars[i] != '.' {
    return None
  }
  i = i + 1
  if !starts_with_str(chars, i, "eyJ") {
    return None
  }
  let mut seg2_len = 0
  while i < n && is_b64url_char(chars[i]) {
    seg2_len = seg2_len + 1
    i = i + 1
  }
  if seg2_len < 10 || i >= n || chars[i] != '.' {
    return None
  }
  i = i + 1
  let mut seg3_len = 0
  while i < n && is_b64url_char(chars[i]) {
    seg3_len = seg3_len + 1
    i = i + 1
  }
  if seg3_len < 10 || !right_boundary_ok(chars, i) {
    return None
  }
  Some((i, "JWT Bearer Token (3-segment base64url)"))
}

///|
fn try_scan_api_secret(chars : Array[Char], start : Int32) -> (Int32, String)? {
  if start > 0 && is_token_char(chars[start - 1]) {
    return None
  }
  let n = chars.length()
  let prefixes : FixedArray[(String, String, Int32)] = [
    ("sk-proj-", "OpenAI Project API Key", 24),
    ("sk-ant-", "Anthropic API Key", 24),
    ("github_pat_", "GitHub Fine-Grained PAT", 24),
    ("ghp_", "GitHub Personal Access Token", 20),
    ("gho_", "GitHub OAuth Token", 20),
    ("ghu_", "GitHub User Token", 20),
    ("ghs_", "GitHub Server Token", 20),
    ("ghr_", "GitHub Refresh Token", 20),
    ("xoxb-", "Slack Bot Token", 20),
    ("xoxp-", "Slack User Token", 20),
    ("xoxa-", "Slack App Token", 20),
    ("xoxr-", "Slack Refresh Token", 20),
    ("AKIA", "AWS Access Key ID", 20),
    ("LTAI", "Alibaba Cloud AccessKey ID", 16),
    ("AKID", "Tencent Cloud SecretId", 24),
    ("sk-", "AI/Service Secret Key", 20),
  ]
  for p_idx = 0; p_idx < prefixes.length(); p_idx = p_idx + 1 {
    let (prefix, label, min_total_len) = prefixes[p_idx]
    if starts_with_str(chars, start, prefix) {
      let mut end = start + prefix.iter().count()
      while end < n && is_token_char(chars[end]) {
        end = end + 1
      }
      let total = end - start
      if total >= min_total_len {
        if prefix == "AKIA" && total != 20 {
          return None
        }
        return Some((end, label))
      }
      return None
    }
  }
  None
}

///|
fn try_scan_email(chars : Array[Char], start : Int32) -> Int32? {
  if !is_ascii_alnum(chars[start]) && chars[start] != '_' {
    return None
  }
  if start > 0 &&
    (is_email_local_char(chars[start - 1]) || chars[start - 1] == '@') {
    return None
  }
  let n = chars.length()
  let mut i = start
  while i < n && is_email_local_char(chars[i]) {
    i = i + 1
  }
  let local_len = i - start
  if local_len == 0 || local_len > 64 || i >= n || chars[i] != '@' {
    return None
  }
  if chars[start] == '.' || chars[i - 1] == '.' {
    return None
  }
  // RFC 5322 dot-atom forbids consecutive dots in local-part (e.g. a..b@example.org)
  for k = start + 1; k < i; k = k + 1 {
    if chars[k] == '.' && chars[k - 1] == '.' {
      return None
    }
  }
  i = i + 1
  let domain_start = i
  while i < n && is_email_domain_char(chars[i]) {
    i = i + 1
  }
  // Trim trailing dots (e.g. sentence-ending period after email)
  while i > domain_start && chars[i - 1] == '.' {
    i = i - 1
  }
  if i <= domain_start ||
    chars[domain_start] == '.' ||
    chars[domain_start] == '-' {
    return None
  }
  // Validate domain labels and TLD >= 2 letters
  let mut dot_count = 0
  let mut label_len = 0
  let mut last_dot = -1
  for k = domain_start; k < i; k = k + 1 {
    if chars[k] == '.' {
      if label_len == 0 {
        return None
      }
      dot_count = dot_count + 1
      label_len = 0
      last_dot = k
    } else {
      label_len = label_len + 1
    }
  }
  if dot_count == 0 || label_len < 2 || label_len > 24 {
    return None
  }
  for k = last_dot + 1; k < i; k = k + 1 {
    if !is_ascii_letter(chars[k]) {
      return None
    }
  }
  if i < n && is_ascii_alnum(chars[i]) {
    return None
  }
  Some(i)
}

///|
fn try_scan_ipv4(chars : Array[Char], start : Int32) -> Int32? {
  if !is_digit(chars[start]) {
    return None
  }
  if start > 0 && (is_ascii_alnum(chars[start - 1]) || chars[start - 1] == '.') {
    return None
  }
  let n = chars.length()
  let mut i = start
  for octet_idx = 0; octet_idx < 4; octet_idx = octet_idx + 1 {
    if octet_idx > 0 {
      if i >= n || chars[i] != '.' {
        return None
      }
      i = i + 1
    }
    let d_start = i
    let mut val = 0
    while i < n && is_digit(chars[i]) {
      val = val * 10 + (chars[i].to_int() - '0'.to_int())
      i = i + 1
      if i - d_start > 3 {
        return None
      }
    }
    let d_len = i - d_start
    if d_len == 0 || val > 255 {
      return None
    }
    if d_len > 1 && chars[d_start] == '0' {
      return None
    }
  }
  if i < n && is_ascii_alnum(chars[i]) {
    return None
  }
  // Reject 5th dotted segment (e.g. 1.2.3.4.5 or 192.0.2.1.org) while allowing
  // a sentence-ending period (e.g. "IP 192.0.2.1.").
  if i < n && chars[i] == '.' && i + 1 < n && is_ascii_alnum(chars[i + 1]) {
    return None
  }
  Some(i)
}

///|
fn try_scan_bank_card(
  chars : Array[Char],
  start : Int32,
) -> (Int32, @finance.BankCard)? {
  if !is_digit(chars[start]) || !left_boundary_ok(chars, start) {
    return None
  }
  let n = chars.length()
  // First try contiguous 13..19 digits
  let mut end = start
  while end < n && is_digit(chars[end]) {
    end = end + 1
  }
  let cont_len = end - start
  if cont_len >= 13 && cont_len <= 19 && right_boundary_ok(chars, end) {
    let raw = String::from_array(chars[start:end])
    if !all_same_digit(raw) {
      match @finance.parse_bank_card(raw) {
        Ok(card) => return Some((end, card))
        Err(_) => ()
      }
    }
  }
  // Second try grouped card formats (4-4-4-4, 4-4-4-4-3, Amex 4-6-5) separated by ' ' or '-'
  if cont_len == 4 && end < n && (chars[end] == ' ' || chars[end] == '-') {
    let sep = chars[end]
    let mut cur = end
    let mut digit_count = 4
    while cur < n && chars[cur] == sep {
      let grp_start = cur + 1
      let mut grp_end = grp_start
      while grp_end < n && is_digit(chars[grp_end]) {
        grp_end = grp_end + 1
      }
      let grp_len = grp_end - grp_start
      if grp_len < 3 || grp_len > 6 {
        break
      }
      digit_count = digit_count + grp_len
      cur = grp_end
      if digit_count > 19 {
        break
      }
    }
    if digit_count >= 13 && digit_count <= 19 && right_boundary_ok(chars, cur) {
      let raw = String::from_array(chars[start:cur])
      if !all_same_digit(raw) {
        match @finance.parse_bank_card(raw) {
          Ok(card) => return Some((cur, card))
          Err(_) => ()
        }
      }
    }
  }
  None
}

///|
fn try_scan_digital_invoice(
  chars : Array[Char],
  start : Int32,
) -> (Int32, @finance.DigitalInvoice)? {
  if !is_digit(chars[start]) || !left_boundary_ok(chars, start) {
    return None
  }
  let n = chars.length()
  // Variant 1: contiguous 20 digits
  if start + 20 <= n {
    let mut all_d = true
    for k = 0; k < 20; k = k + 1 {
      if !is_digit(chars[start + k]) {
        all_d = false
        break
      }
    }
    if all_d && right_boundary_ok(chars, start + 20) {
      let raw = String::from_array(chars[start:start + 20])
      match @finance.parse_digital_invoice(raw) {
        Ok(inv) => return Some((start + 20, inv))
        Err(_) => ()
      }
    }
  }
  // Variant 2: grouped 5x4 digits with uniform ' ' or '-' separator (e.g. 2444 2000 0001 2345 6789)
  if start + 24 <= n && (chars[start + 4] == ' ' || chars[start + 4] == '-') {
    let sep = chars[start + 4]
    let mut ok_grp = true
    for k = 0; k < 24; k = k + 1 {
      let c = chars[start + k]
      if k == 4 || k == 9 || k == 14 || k == 19 {
        if c != sep {
          ok_grp = false
          break
        }
      } else if !is_digit(c) {
        ok_grp = false
        break
      }
    }
    if ok_grp && right_boundary_ok(chars, start + 24) {
      let raw = String::from_array(chars[start:start + 24])
      match @finance.parse_digital_invoice(raw) {
        Ok(inv) => return Some((start + 24, inv))
        Err(_) => ()
      }
    }
  }
  None
}

///|
fn try_scan_cn_mobile(
  chars : Array[Char],
  start : Int32,
) -> (Int32, @finance.CnMobile)? {
  let n = chars.length()
  // Variant 1: +86 13812345678 or +86-138-1234-5678
  if chars[start] == '+' &&
    start + 13 <= n &&
    chars[start + 1] == '8' &&
    chars[start + 2] == '6' &&
    left_boundary_ok(chars, start) {
    let mut p = start + 3
    if p < n && (chars[p] == ' ' || chars[p] == '-') {
      p = p + 1
    }
    let mut end = p
    let mut digits = 0
    while end < n && digits < 11 {
      if is_digit(chars[end]) {
        digits = digits + 1
        end = end + 1
      } else if (chars[end] == '-' || chars[end] == ' ') &&
        (digits == 3 || digits == 7) {
        end = end + 1
      } else {
        break
      }
    }
    if digits == 11 && right_boundary_ok(chars, end) {
      let raw = String::from_array(chars[start:end])
      match @finance.parse_cn_mobile(raw) {
        Some(m) => return Some((end, m))
        None => ()
      }
    }
  }
  // Variant 2: compact/grouped 86 prefix (e.g. 8613812345678 or 86 138 1234 5678)
  if chars[start] == '8' &&
    start + 13 <= n &&
    chars[start + 1] == '6' &&
    left_boundary_ok(chars, start) {
    let mut p = start + 2
    if p < n && (chars[p] == ' ' || chars[p] == '-') {
      p = p + 1
    }
    let mut end = p
    let mut digits = 0
    while end < n && digits < 11 {
      if is_digit(chars[end]) {
        digits = digits + 1
        end = end + 1
      } else if (chars[end] == '-' || chars[end] == ' ') &&
        (digits == 3 || digits == 7) {
        end = end + 1
      } else {
        break
      }
    }
    if digits == 11 && right_boundary_ok(chars, end) {
      let raw = String::from_array(chars[start:end])
      match @finance.parse_cn_mobile(raw) {
        Some(m) => return Some((end, m))
        None => ()
      }
    }
  }
  // Variant 3: 13812345678, 138-1234-5678, or 138 1234 5678
  // Reject bare `+1...` (non-+86 international prefix) so `+13812345678` is never misread as CN mobile.
  if chars[start] == '1' &&
    left_boundary_ok(chars, start) &&
    !(start > 0 && chars[start - 1] == '+') {
    // Plain 11 digits
    if start + 11 <= n && right_boundary_ok(chars, start + 11) {
      let raw = String::from_array(chars[start:start + 11])
      match @finance.parse_cn_mobile(raw) {
        Some(m) => return Some((start + 11, m))
        None => ()
      }
    }
    // Grouped 3-4-4 form with uniform '-' or ' '
    if start + 13 <= n &&
      (chars[start + 3] == '-' || chars[start + 3] == ' ') &&
      chars[start + 8] == chars[start + 3] &&
      right_boundary_ok(chars, start + 13) {
      let raw = String::from_array(chars[start:start + 13])
      match @finance.parse_cn_mobile(raw) {
        Some(m) => return Some((start + 13, m))
        None => ()
      }
    }
  }
  None
}

///|
fn try_scan_cn_landline(chars : Array[Char], start : Int32) -> Int32? {
  if chars[start] != '0' || !left_boundary_ok(chars, start) {
    return None
  }
  let n = chars.length()
  // Require hyphenated area-local form in free text to eliminate numeric false positives
  let mut i = start
  while i < n && is_digit(chars[i]) && i - start < 4 {
    i = i + 1
  }
  let area_len = i - start
  if (area_len != 3 && area_len != 4) || i >= n || chars[i] != '-' {
    return None
  }
  i = i + 1
  let local_start = i
  while i < n && is_digit(chars[i]) && i - local_start < 8 {
    i = i + 1
  }
  if !right_boundary_ok(chars, i) {
    return None
  }
  let raw = String::from_array(chars[start:i])
  if @finance.is_valid_cn_landline(raw) {
    Some(i)
  } else {
    None
  }
}

///|
fn is_plate_province_start(c : Char) -> Bool {
  match c {
    '京'
    | '津'
    | '沪'
    | '渝'
    | '冀'
    | '豫'
    | '云'
    | '辽'
    | '黑'
    | '湘'
    | '皖'
    | '鲁'
    | '新'
    | '苏'
    | '浙'
    | '赣'
    | '鄂'
    | '桂'
    | '甘'
    | '晋'
    | '蒙'
    | '陕'
    | '吉'
    | '闽'
    | '贵'
    | '粤'
    | '青'
    | '藏'
    | '川'
    | '宁'
    | '琼' => true
    _ => false
  }
}

///|
fn try_scan_license_plate(
  chars : Array[Char],
  start : Int32,
) -> (Int32, @finance.CnLicensePlate)? {
  let n = chars.length()
  if start + 7 > n || !is_plate_province_start(chars[start]) {
    return None
  }
  // Try longest valid form first: 9 (with separator + 8-char NEV), 8, 7
  let lens : FixedArray[Int32] = [9, 8, 7]
  for k = 0; k < lens.length(); k = k + 1 {
    let l = lens[k]
    if start + l <= n && right_boundary_ok(chars, start + l) {
      let last_ch = chars[start + l - 1]
      if last_ch == ' ' || last_ch == '-' || last_ch == '·' {
        continue
      }
      let raw = String::from_array(chars[start:start + l])
      match @finance.parse_cn_license_plate(raw) {
        Some(plate) => return Some((start + l, plate))
        None => ()
      }
    }
  }
  None
}

///|
fn carrier_label(c : @finance.MobileCarrier) -> String {
  match c {
    @finance.ChinaMobile => "ChinaMobile"
    @finance.ChinaUnicom => "ChinaUnicom"
    @finance.ChinaTelecom => "ChinaTelecom"
    @finance.ChinaBroadnet => "ChinaBroadnet"
    @finance.VirtualOrOther => "Virtual/Other"
  }
}

///|
fn network_label(n : @finance.CardNetwork) -> String {
  match n {
    @finance.UnionPay => "UnionPay"
    @finance.Visa => "Visa"
    @finance.Mastercard => "Mastercard"
    @finance.Amex => "Amex"
    @finance.Jcb => "JCB"
    @finance.Unknown => "Unknown"
  }
}

///|
fn plate_kind_label(k : @finance.PlateKind) -> String {
  match k {
    @finance.StandardFuel => "StandardFuel"
    @finance.NewEnergySmall => "NewEnergySmall"
    @finance.NewEnergyLarge => "NewEnergyLarge"
  }
}

///|
fn gender_label(g : @cnid.Gender) -> String {
  match g {
    @cnid.Male => "Male"
    @cnid.Female => "Female"
  }
}

///|
fn risk_rank(r : RiskLevel) -> Int32 {
  match r {
    Critical => 3
    High => 2
    Medium => 1
  }
}

///|
fn has_order_negative_context(chars : Array[Char], start : Int32) -> Bool {
  let mut end = start
  while end > 0 &&
        (
          chars[end - 1] == ' ' ||
          chars[end - 1] == '\t' ||
          chars[end - 1] == ':' ||
          chars[end - 1] == '：' ||
          chars[end - 1] == '=' ||
          chars[end - 1] == '#'
        ) {
    end = end - 1
  }
  let win_start = if end > 12 { end - 12 } else { 0 }
  let prefix = String::from_array(chars[win_start:end])
  prefix.contains("订单号") ||
  prefix.contains("流水号") ||
  prefix.contains("运单号") ||
  prefix.contains("交易号") ||
  prefix.contains("order_id") ||
  prefix.contains("order_no")
}

///|
fn candidate_precedes(a : Finding, b : Finding) -> Bool {
  if a.start_char != b.start_char {
    return a.start_char < b.start_char
  }
  let len_a = a.end_char - a.start_char
  let len_b = b.end_char - b.start_char
  if len_a != len_b {
    return len_a > len_b
  }
  // Prefer CnMobile over a heuristic Unknown-BIN 13-digit Luhn match (e.g. 8613812345678).
  if a.kind == CnMobile && b.kind == BankCard && b.confidence == Heuristic {
    return true
  }
  if b.kind == CnMobile && a.kind == BankCard && a.confidence == Heuristic {
    return false
  }
  entity_priority(a.kind) > entity_priority(b.kind)
}

///|
/// Scan arbitrary Unicode text for sensitive Chinese & technical entities
/// using `policy`, resolving overlapping candidates deterministically.
pub fn scan_with_policy(text : String, policy : ScanPolicy) -> Array[Finding] {
  let chars = text.iter().collect()
  let n = chars.length()
  if n == 0 {
    return []
  }
  let (lines, cols) = build_line_col_map(chars)
  let candidates : Array[Finding] = Array(capacity=16)
  fn push_cand(
    kind : EntityKind,
    start : Int32,
    end : Int32,
    conf : Confidence,
    detail : String,
  ) -> Unit {
    let val = String::from_array(chars[start:end])
    if is_allowlisted(policy.allowlist, val) {
      return
    }
    candidates.push({
      kind,
      value: val,
      start_char: start,
      end_char: end,
      line: lines[start],
      column: cols[start],
      confidence: conf,
      risk: entity_risk(kind),
      detail,
    })
  }

  for i = 0; i < n; i = i + 1 {
    if policy.enable_jwt && chars[i] == 'e' {
      match try_scan_jwt(chars, i) {
        Some((end, detail)) => push_cand(JwtToken, i, end, Verified, detail)
        None => ()
      }
    }
    if policy.enable_api_secret {
      match try_scan_api_secret(chars, i) {
        Some((end, detail)) => push_cand(ApiSecret, i, end, Verified, detail)
        None => ()
      }
    }
    if policy.enable_cn_id &&
      is_digit(chars[i]) &&
      i + 18 <= n &&
      left_boundary_ok(chars, i) &&
      right_boundary_ok(chars, i + 18) {
      let raw = String::from_array(chars[i:i + 18])
      match @cnid.parse(raw) {
        Ok(info) =>
          push_cand(
            CnResidentId,
            i,
            i + 18,
            Verified,
            "GB 11643-1999 (" +
            info.province_name +
            ", " +
            gender_label(info.gender) +
            ")",
          )
        Err(_) => ()
      }
    }
    if policy.enable_uscc &&
      is_ascii_alnum(chars[i]) &&
      i + 18 <= n &&
      left_boundary_ok(chars, i) &&
      right_boundary_ok(chars, i + 18) {
      let raw = String::from_array(chars[i:i + 18])
      match @uscc.parse(raw) {
        Ok(info) =>
          push_cand(
            CnUscc,
            i,
            i + 18,
            Verified,
            "GB 32100-2015 (" +
            info.province_name +
            ", " +
            info.category_name +
            ")",
          )
        Err(_) => ()
      }
    }
    if policy.enable_bank_card && is_digit(chars[i]) {
      match try_scan_bank_card(chars, i) {
        Some((end, card)) => {
          let conf = if card.network != @finance.Unknown &&
            !has_order_negative_context(chars, i) {
            Verified
          } else {
            Heuristic
          }
          push_cand(
            BankCard,
            i,
            end,
            conf,
            "ISO 7812 Luhn (" + network_label(card.network) + ")",
          )
        }
        None => ()
      }
    }
    if policy.enable_digital_invoice && is_digit(chars[i]) {
      match try_scan_digital_invoice(chars, i) {
        Some((end, inv)) =>
          // 20-digit e-invoice has structural rules without a check digit, so confidence is Heuristic.
          push_cand(
            CnDigitalInvoice,
            i,
            end,
            Heuristic,
            "STA Digital E-Invoice (" +
            inv.province_name +
            ", " +
            inv.year.to_string() +
            ")",
          )
        None => ()
      }
    }
    if policy.enable_email && (is_ascii_alnum(chars[i]) || chars[i] == '_') {
      match try_scan_email(chars, i) {
        Some(end) => push_cand(Email, i, end, Heuristic, "Email Address")
        None => ()
      }
    }
    if policy.enable_cn_mobile &&
      (chars[i] == '1' || chars[i] == '+' || chars[i] == '8') {
      match try_scan_cn_mobile(chars, i) {
        Some((end, mobile)) =>
          push_cand(
            CnMobile,
            i,
            end,
            Heuristic,
            "CN Mobile (" + carrier_label(mobile.carrier) + ")",
          )
        None => ()
      }
    }
    if policy.enable_cn_landline && chars[i] == '0' {
      match try_scan_cn_landline(chars, i) {
        Some(end) => push_cand(CnLandline, i, end, Heuristic, "CN Landline")
        None => ()
      }
    }
    if policy.enable_license_plate {
      match try_scan_license_plate(chars, i) {
        Some((end, plate)) =>
          push_cand(
            CnLicensePlate,
            i,
            end,
            Heuristic,
            "CN License Plate (" + plate_kind_label(plate.kind) + ")",
          )
        None => ()
      }
    }
    if policy.enable_ipv4 && is_digit(chars[i]) {
      match try_scan_ipv4(chars, i) {
        Some(end) => push_cand(Ipv4, i, end, Heuristic, "IPv4 Address")
        None => ()
      }
    }
    for r_idx = 0; r_idx < policy.custom_rules.length(); r_idx = r_idx + 1 {
      let rule = policy.custom_rules[r_idx]
      if left_boundary_ok(chars, i) && starts_with_str(chars, i, rule.prefix) {
        let body_start = i + rule.prefix.iter().count()
        let mut end = body_start
        while end < n &&
              is_token_char(chars[end]) &&
              end - body_start < rule.max_body_len {
          end = end + 1
        }
        let body_len = end - body_start
        if body_len >= rule.min_body_len && right_boundary_ok(chars, end) {
          push_cand(
            Custom(rule.tag),
            i,
            end,
            Heuristic,
            "Custom Rule: " + rule.tag,
          )
        }
      }
    }
  }

  // Deterministic insertion sort by (start ASC, len DESC, priority DESC)
  for i = 1; i < candidates.length(); i = i + 1 {
    let key = candidates[i]
    let mut j = i - 1
    while j >= 0 && candidate_precedes(key, candidates[j]) {
      candidates[j + 1] = candidates[j]
      j = j - 1
    }
    candidates[j + 1] = key
  }

  // Greedy non-overlapping selection with overlap risk preservation:
  // If a longer lower-risk span (e.g., Email) absorbs an embedded higher-risk
  // candidate (e.g., Visa BankCard in local-part), preserve the higher risk!
  let result : Array[Finding] = Array(capacity=candidates.length())
  let mut cursor = 0
  for i = 0; i < candidates.length(); i = i + 1 {
    let cand = candidates[i]
    if cand.start_char >= cursor {
      result.push(cand)
      cursor = cand.end_char
    } else if result.length() > 0 {
      let last_idx = result.length() - 1
      let prev = result[last_idx]
      // Skip escalating when an Unknown-BIN heuristic bank card overlaps a CnMobile on exact same span
      let is_mobile_vs_unknown_card = prev.kind == CnMobile &&
        cand.kind == BankCard &&
        cand.confidence == Heuristic &&
        prev.start_char == cand.start_char &&
        prev.end_char == cand.end_char
      if !is_mobile_vs_unknown_card &&
        risk_rank(cand.risk) > risk_rank(prev.risk) {
        result[last_idx] = {
          ..prev,
          risk: cand.risk,
          detail: prev.detail +
          " (contains embedded " +
          entity_tag(cand.kind) +
          ")",
        }
      }
    }
  }
  result
}

///|
/// Scan text using `ScanPolicy::default()`.
pub fn scan(text : String) -> Array[Finding] {
  scan_with_policy(text, ScanPolicy::default())
}
