///|
/// Mainland China mobile telecom operator inferred from the 3-to-4 digit prefix.
#derive(Eq, Debug)
pub(all) enum MobileCarrier {
  ChinaMobile
  ChinaUnicom
  ChinaTelecom
  ChinaBroadnet
  VirtualOrOther
}

///|
/// Validated Mainland China 11-digit mobile phone number.
#derive(Eq, Debug)
pub(all) struct CnMobile {
  normalized : String
  prefix : String
  carrier : MobileCarrier
}

///|
/// License plate category for Mainland China vehicle registration plates.
#derive(Eq, Debug)
pub(all) enum PlateKind {
  StandardFuel
  NewEnergySmall
  NewEnergyLarge
}

///|
/// Validated Mainland China vehicle license plate.
#derive(Eq, Debug)
pub(all) struct CnLicensePlate {
  normalized : String
  province_short : Char
  city_code : Char
  kind : PlateKind
}

///|
fn is_ascii_digit(c : Char) -> Bool {
  c >= '0' && c <= '9'
}

///|
fn upper_ascii(c : Char) -> Char {
  if c >= 'a' && c <= 'z' {
    Int32::unsafe_to_char(c.to_int() - 32)
  } else {
    c
  }
}

///|
/// Infer Mainland China telecom carrier for a 3-digit mobile prefix.
pub fn detect_carrier(prefix3 : String) -> MobileCarrier {
  match prefix3 {
    "134"
    | "135"
    | "136"
    | "137"
    | "138"
    | "139"
    | "147"
    | "150"
    | "151"
    | "152"
    | "157"
    | "158"
    | "159"
    | "172"
    | "178"
    | "182"
    | "183"
    | "184"
    | "187"
    | "188"
    | "195"
    | "197"
    | "198" => ChinaMobile
    "130"
    | "131"
    | "132"
    | "145"
    | "155"
    | "156"
    | "166"
    | "167"
    | "175"
    | "176"
    | "185"
    | "186"
    | "196" => ChinaUnicom
    "133"
    | "149"
    | "153"
    | "173"
    | "177"
    | "180"
    | "181"
    | "189"
    | "190"
    | "191"
    | "193"
    | "199" => ChinaTelecom
    "192" => ChinaBroadnet
    _ => VirtualOrOther
  }
}

///|
/// Validate and parse a Mainland China 11-digit mobile number (accepts optional
/// `+86` / `86` country prefix and spaces/hyphens). When a leading `'+'` is
/// present, it must be immediately followed by `"86"`.
pub fn parse_cn_mobile(input : String) -> CnMobile? {
  let raw = input.iter().collect()
  let has_plus = raw.length() > 0 && raw[0] == '+'
  let digits : Array[Char] = Array(capacity=14)
  for i = 0; i < raw.length(); i = i + 1 {
    let c = raw[i]
    if c == ' ' || c == '-' {
      continue
    }
    if c == '+' && i == 0 {
      continue
    }
    if !is_ascii_digit(c) {
      return None
    }
    digits.push(c)
  }
  let start = if has_plus {
    if digits.length() == 13 && digits[0] == '8' && digits[1] == '6' {
      2
    } else {
      return None
    }
  } else if digits.length() == 13 && digits[0] == '8' && digits[1] == '6' {
    2
  } else if digits.length() == 11 {
    0
  } else {
    return None
  }
  if digits[start] != '1' {
    return None
  }
  let second = digits[start + 1]
  if second < '3' || second > '9' {
    return None
  }
  let normalized = String::from_array(digits[start:start + 11])
  let prefix = String::from_array(digits[start:start + 3])
  Some({ normalized, prefix, carrier: detect_carrier(prefix), })
}

///|
/// Return `true` if `input` is a valid Mainland China mobile phone number.
pub fn is_valid_cn_mobile(input : String) -> Bool {
  parse_cn_mobile(input) is Some(_)
}

///|
/// Mask a Chinese mobile number as `138****5678`.
pub fn mask_cn_mobile(input : String) -> String {
  match parse_cn_mobile(input) {
    Some(m) => {
      let cs = m.normalized.iter().collect()
      let buf = StringBuilder(capacity=11)
      for i = 0; i < 3; i = i + 1 {
        buf.write_char(cs[i])
      }
      buf.write_string("****")
      for i = 7; i < 11; i = i + 1 {
        buf.write_char(cs[i])
      }
      buf.to_string()
    }
    None => "***"
  }
}

///|
/// Validate a Mainland China landline phone number with area code
/// (e.g., `010-88886666`, `0755-26661234`, `02158881234`).
pub fn is_valid_cn_landline(input : String) -> Bool {
  let cs = input.iter().collect()
  let n = cs.length()
  if n < 10 || n > 13 {
    return false
  }
  if cs[0] != '0' {
    return false
  }
  let mut hyphen_idx = -1
  for i = 0; i < n; i = i + 1 {
    if cs[i] == '-' {
      if hyphen_idx != -1 {
        return false
      }
      hyphen_idx = i
    } else if !is_ascii_digit(cs[i]) {
      return false
    }
  }
  if hyphen_idx != -1 {
    let area_len = hyphen_idx
    let local_len = n - hyphen_idx - 1
    if area_len == 3 {
      // 010 or 020..029 require 8 local digits
      let is_3digit_area = (cs[1] == '1' && cs[2] == '0') || cs[1] == '2'
      is_3digit_area && local_len == 8 && cs[hyphen_idx + 1] != '0'
    } else if area_len == 4 {
      let is_4digit_area = cs[1] >= '3' && cs[1] <= '9'
      is_4digit_area &&
      (local_len == 7 || local_len == 8) &&
      cs[hyphen_idx + 1] != '0'
    } else {
      false
    }
  } else {
    // Compact form without hyphen
    let is_3digit_area = (cs[1] == '1' && cs[2] == '0') || cs[1] == '2'
    if is_3digit_area {
      n == 11 && cs[3] != '0'
    } else if cs[1] >= '3' && cs[1] <= '9' {
      (n == 11 || n == 12) && cs[4] != '0'
    } else {
      false
    }
  }
}

///|
fn is_province_short(c : Char) -> Bool {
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
fn is_plate_letter(c : Char) -> Bool {
  let u = upper_ascii(c)
  u >= 'A' && u <= 'Z' && u != 'I' && u != 'O'
}

///|
fn is_plate_alnum(c : Char) -> Bool {
  is_ascii_digit(c) || is_plate_letter(c)
}

///|
fn is_nev_type_letter(c : Char) -> Bool {
  // GA 36-2018 + MPS expanded NEV series (e.g., Zhengzhou 豫AE):
  // Pure electric: D, A, B, C, E; Plug-in hybrid: F, G, H, J, K.
  match c {
    'D' | 'A' | 'B' | 'C' | 'E' | 'F' | 'G' | 'H' | 'J' | 'K' => true
    _ => false
  }
}

///|
/// Validate and parse a Mainland China civilian vehicle license plate
/// (both 7-character fuel plates with GA 36 letter-count constraint and
/// 8-character New Energy Vehicle plates including MPS expanded letters).
pub fn parse_cn_license_plate(input : String) -> CnLicensePlate? {
  let raw = input.iter().collect()
  let chars : Array[Char] = Array(capacity=8)
  for i = 0; i < raw.length(); i = i + 1 {
    let c = raw[i]
    if c == '·' || c == '-' || c == ' ' {
      continue
    }
    chars.push(upper_ascii(c))
  }
  let n = chars.length()
  if n != 7 && n != 8 {
    return None
  }
  if !is_province_short(chars[0]) || !is_plate_letter(chars[1]) {
    return None
  }
  if n == 7 {
    // 5 alphanumeric chars (no I/O); final char may also be 挂/学/警/港/澳.
    // Standard civilian plates allow at most 2 letters in the 5-char serial.
    let mut letter_count = 0
    for i = 2; i < 6; i = i + 1 {
      if !is_plate_alnum(chars[i]) {
        return None
      }
      if is_plate_letter(chars[i]) {
        letter_count = letter_count + 1
      }
    }
    let last = chars[6]
    let is_special_suffix = last == '挂' ||
      last == '学' ||
      last == '警' ||
      last == '港' ||
      last == '澳'
    if !is_plate_alnum(last) && !is_special_suffix {
      return None
    }
    if is_plate_letter(last) {
      letter_count = letter_count + 1
    }
    if letter_count > 2 {
      return None
    }
    Some({
      normalized: String::from_array(chars),
      province_short: chars[0],
      city_code: chars[1],
      kind: StandardFuel,
    })
  } else {
    // 8-char NEV plate: small NEV [NEV-letter][alnum][digit x4], large NEV [digit x5][NEV-letter]
    let is_small_nev = is_nev_type_letter(chars[2]) &&
      is_plate_alnum(chars[3]) &&
      is_ascii_digit(chars[4]) &&
      is_ascii_digit(chars[5]) &&
      is_ascii_digit(chars[6]) &&
      is_ascii_digit(chars[7])
    let is_large_nev = is_ascii_digit(chars[2]) &&
      is_ascii_digit(chars[3]) &&
      is_ascii_digit(chars[4]) &&
      is_ascii_digit(chars[5]) &&
      is_ascii_digit(chars[6]) &&
      is_nev_type_letter(chars[7])
    if is_small_nev {
      Some({
        normalized: String::from_array(chars),
        province_short: chars[0],
        city_code: chars[1],
        kind: NewEnergySmall,
      })
    } else if is_large_nev {
      Some({
        normalized: String::from_array(chars),
        province_short: chars[0],
        city_code: chars[1],
        kind: NewEnergyLarge,
      })
    } else {
      None
    }
  }
}

///|
/// Return `true` when `input` is a valid Mainland China license plate.
pub fn is_valid_cn_license_plate(input : String) -> Bool {
  parse_cn_license_plate(input) is Some(_)
}
