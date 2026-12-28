///|
/// Issuance channel encoded in the 5th digit of a 20-digit Chinese
/// Fully Digitalized Electronic Invoice (数电票).
/// Per STA Announcement No. 11 (2024) and Railway E-Ticket notices, known
/// channel digits are classified while preserving the raw channel character
/// for forward compatibility with future STA assignments.
#derive(Eq, Debug)
pub(all) enum DigitalInvoiceChannel {
  /// `2` — 电子发票服务平台 (standard fully digitalized e-invoice)
  ElectronicPlatform
  /// `1` — 增值税发票管理系统 / 协同通道
  TaxControlSystem
  /// `7` — 税务机关代开 / 特定业务通道
  TaxAuthorityIssued
  /// `9` — 铁路 / 民航电子客票数电通道
  TransportEticket
  /// Any other digit assigned in future STA rules (raw digit preserved).
  OtherChannel(Char)
}

///|
/// Structured error returned when an invoice number or code fails validation.
#derive(Eq, Debug)
pub(all) enum InvoiceError {
  InvalidLength(Int32)
  InvalidCharacter(Int32, Char)
  InvalidYear(Int32)
  InvalidProvinceCode(String)
  InvalidChannel(Char)
  ZeroSequence
  InvalidPrefix(Char)
  InvalidVatKind(String)
}

///|
/// Parsed 20-digit Chinese Fully Digitalized E-Invoice number (数电票号码).
/// Per STA Announcement No. 11 (2024) Art. 4:
/// - digits 1–2: issuance year (2-digit)
/// - digits 3–4: provincial tax bureau regional code
/// - digit 5: issuance channel / source code
/// - digits 6–20: 15-digit sequential number (`digits[5:20]`)
#derive(Eq, Debug)
pub(all) struct DigitalInvoice {
  normalized : String
  year : Int32
  province_code : String
  province_name : String
  channel_code : Char
  channel : DigitalInvoiceChannel
  sequence : String
}

///|
/// Category inferred from a legacy 10-digit or 12-digit Chinese VAT invoice code.
/// Per STA notices on 12-digit VAT codes (leading digit `'0'`):
/// - suffix `"11"`: 增值税电子普通发票
/// - suffix `"12"`: 收费公路通行费增值税电子普通发票
/// - suffix `"13"`: 增值税电子专用发票
/// - suffix `"04"` / `"05"`: 纸质增值税普通发票（折叠票二联/五联）
/// - suffix `"06"` / `"07"`: 增值税普通发票（卷票）
#derive(Eq, Debug)
pub(all) enum VatInvoiceKind {
  /// 10-digit VAT special / legacy general invoice code
  LegacySpecial10
  /// 12-digit VAT electronic general invoice (suffix `11`)
  ElectronicGeneral12
  /// 12-digit VAT electronic toll invoice (suffix `12`)
  ElectronicToll12
  /// 12-digit VAT electronic special invoice (suffix `13`)
  ElectronicSpecial12
  /// 12-digit paper VAT general invoice (suffix `04` or `05`)
  PaperGeneral12
  /// 12-digit roll VAT general invoice (suffix `06` or `07`)
  RollGeneral12
}

///|
/// Parsed 10-digit or 12-digit Chinese VAT invoice code (增值税发票代码).
/// Note: `year` is the invoice **edition / plate year (制版年度)** encoded in
/// the code, not necessarily the issuance date. Format validation does not
/// verify tax-bureau authenticity.
#derive(Eq, Debug)
pub(all) struct VatInvoiceCode {
  normalized : String
  length : Int32
  province_code : String
  province_name : String
  year : Int32
  kind : VatInvoiceKind
}

///|
fn tax_province_name(code : String) -> String? {
  match code {
    "11" => Some("北京市")
    "12" => Some("天津市")
    "13" => Some("河北省")
    "14" => Some("山西省")
    "15" => Some("内蒙古自治区")
    "21" => Some("辽宁省")
    "22" => Some("吉林省")
    "23" => Some("黑龙江省")
    "31" => Some("上海市")
    "32" => Some("江苏省")
    "33" => Some("浙江省")
    "34" => Some("安徽省")
    "35" => Some("福建省")
    "36" => Some("江西省")
    "37" => Some("山东省")
    "41" => Some("河南省")
    "42" => Some("湖北省")
    "43" => Some("湖南省")
    "44" => Some("广东省")
    "45" => Some("广西壮族自治区")
    "46" => Some("海南省")
    "50" => Some("重庆市")
    "51" => Some("四川省")
    "52" => Some("贵州省")
    "53" => Some("云南省")
    "54" => Some("西藏自治区")
    "61" => Some("陕西省")
    "62" => Some("甘肃省")
    "63" => Some("青海省")
    "64" => Some("宁夏回族自治区")
    "65" => Some("新疆维吾尔自治区")
    _ => None
  }
}

///|
fn strip_invoice_separators(
  input : String,
) -> Result[Array[Char], InvoiceError] {
  let raw = input.iter().collect()
  let digits : Array[Char] = Array(capacity=raw.length())
  for i = 0; i < raw.length(); i = i + 1 {
    let c = raw[i]
    if c == ' ' || c == '-' {
      continue
    }
    if !is_ascii_digit(c) {
      return Err(InvalidCharacter(i, c))
    }
    digits.push(c)
  }
  Ok(digits)
}

///|
fn two_digits_to_int(a : Char, b : Char) -> Int32 {
  (a.to_int() - '0'.to_int()) * 10 + (b.to_int() - '0'.to_int())
}

///|
/// Validate and parse a 20-digit Chinese Fully Digitalized E-Invoice number
/// (数电票号码). Accepts optional spaces or hyphens.
/// Per STA Announcement No. 11 (2024) Art. 4, digits 6–20 (`digits[5:20]`) form
/// the 15-digit sequential number (rejecting an all-zero sequence).
pub fn parse_digital_invoice(
  input : String,
) -> Result[DigitalInvoice, InvoiceError] {
  let digits = match strip_invoice_separators(input) {
    Ok(d) => d
    Err(e) => return Err(e)
  }
  if digits.length() != 20 {
    return Err(InvalidLength(digits.length()))
  }
  let yy = two_digits_to_int(digits[0], digits[1])
  // China began national digitalized e-invoice rollout in Dec 2021.
  if yy < 21 || yy > 99 {
    return Err(InvalidYear(2000 + yy))
  }
  let province_code = String::from_array([digits[2], digits[3]])
  let province_name = match tax_province_name(province_code) {
    Some(name) => name
    None => return Err(InvalidProvinceCode(province_code))
  }
  let channel_code = digits[4]
  let channel = match channel_code {
    '2' => ElectronicPlatform
    '1' => TaxControlSystem
    '7' => TaxAuthorityIssued
    '9' => TransportEticket
    other => return Err(InvalidChannel(other))
  }
  // STA Announcement No. 11 (2024) Art. 4: digits 6..20 (indices 5..19) are the 15-digit sequence.
  let mut all_zero = true
  for i = 5; i < 20; i = i + 1 {
    if digits[i] != '0' {
      all_zero = false
      break
    }
  }
  if all_zero {
    return Err(ZeroSequence)
  }
  let normalized = String::from_array(digits)
  let sequence = String::from_array(digits[5:20])
  Ok({
    normalized,
    year: 2000 + yy,
    province_code,
    province_name,
    channel_code,
    channel,
    sequence,
  })
}

///|
/// Return `true` when `input` is a valid 20-digit Chinese digitalized e-invoice number.
pub fn is_valid_digital_invoice(input : String) -> Bool {
  parse_digital_invoice(input) is Ok(_)
}

///|
/// Validate and parse a legacy 10-digit or 12-digit Chinese VAT invoice code
/// (增值税发票代码).
/// - 10-digit codes (国税函发〔1995〕18 号): `yy >= 94` maps to `1900 + yy`,
///   `yy <= 49` maps to `2000 + yy`.
/// - 12-digit VAT codes: leading digit must be `'0'` for verified STA VAT
///   invoice kinds (`11` electronic general, `12` electronic toll, `13`
///   electronic special, `04`/`05` paper general, `06`/`07` roll general);
///   unrecognized suffixes return `Err(InvalidVatKind)`.
pub fn parse_vat_invoice_code(
  input : String,
) -> Result[VatInvoiceCode, InvoiceError] {
  let digits = match strip_invoice_separators(input) {
    Ok(d) => d
    Err(e) => return Err(e)
  }
  let n = digits.length()
  if n != 10 && n != 12 {
    return Err(InvalidLength(n))
  }
  if n == 10 {
    let province_code = String::from_array([digits[0], digits[1]])
    let province_name = match tax_province_name(province_code) {
      Some(name) => name
      None => return Err(InvalidProvinceCode(province_code))
    }
    let yy = two_digits_to_int(digits[4], digits[5])
    let edition_year = if yy >= 94 && yy <= 99 {
      1900 + yy
    } else if yy >= 0 && yy <= 49 {
      2000 + yy
    } else {
      return Err(InvalidYear(1900 + yy))
    }
    Ok({
      normalized: String::from_array(digits),
      length: 10,
      province_code,
      province_name,
      year: edition_year,
      kind: LegacySpecial10,
    })
  } else {
    if digits[0] != '0' {
      return Err(InvalidPrefix(digits[0]))
    }
    let province_code = String::from_array([digits[1], digits[2]])
    let province_name = match tax_province_name(province_code) {
      Some(name) => name
      None => return Err(InvalidProvinceCode(province_code))
    }
    let yy = two_digits_to_int(digits[5], digits[6])
    let suffix = String::from_array([digits[10], digits[11]])
    let kind = match suffix {
      "11" => ElectronicGeneral12
      "12" => ElectronicToll12
      "13" => ElectronicSpecial12
      "04" | "05" => PaperGeneral12
      "06" | "07" => RollGeneral12
      other => return Err(InvalidVatKind(other))
    }
    Ok({
      normalized: String::from_array(digits),
      length: 12,
      province_code,
      province_name,
      year: 2000 + yy,
      kind,
    })
  }
}

///|
/// Return `true` when `input` is a valid 8-digit legacy VAT invoice serial number
/// (non-zero; format check only).
pub fn is_valid_vat_invoice_no(input : String) -> Bool {
  match strip_invoice_separators(input) {
    Ok(digits) => {
      if digits.length() != 8 {
        return false
      }
      for i = 0; i < 8; i = i + 1 {
        if digits[i] != '0' {
          return true
        }
      }
      false
    }
    Err(_) => false
  }
}

///|
/// Mask a validated 20-digit digitalized e-invoice number as
/// `241120**********1234`, or a 10/12-digit VAT code preserving prefix and suffix.
pub fn mask_invoice_no(input : String) -> String {
  match parse_digital_invoice(input) {
    Ok(inv) => {
      let cs = inv.normalized.iter().collect()
      let buf = StringBuilder(capacity=20)
      for i = 0; i < 6; i = i + 1 {
        buf.write_char(cs[i])
      }
      buf.write_string("**********")
      for i = 16; i < 20; i = i + 1 {
        buf.write_char(cs[i])
      }
      buf.to_string()
    }
    Err(_) =>
      match parse_vat_invoice_code(input) {
        Ok(code) => {
          let cs = code.normalized.iter().collect()
          let n = cs.length()
          let buf = StringBuilder(capacity=n)
          for i = 0; i < 4; i = i + 1 {
            buf.write_char(cs[i])
          }
          for _i = 4; _i < n - 2; _i = _i + 1 {
            buf.write_char('*')
          }
          buf.write_char(cs[n - 2])
          buf.write_char(cs[n - 1])
          buf.to_string()
        }
        Err(_) => "***"
      }
  }
}
