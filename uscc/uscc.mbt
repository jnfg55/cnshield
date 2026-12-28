///|
/// Structured error returned when a GB 32100-2015 Unified Social Credit Code
/// or GB 11714-1997 Organization Code fails validation.
#derive(Eq, Debug)
pub(all) enum UsccError {
  InvalidLength(Int32)
  InvalidCharacter(Int32, Char)
  InvalidRegistrationAuthority(Char)
  InvalidEntityCategory(Char, Char)
  InvalidProvinceCode(String)
  InvalidOrgCode(String)
  ChecksumMismatch(Char, Char)
}

///|
/// Parsed metadata extracted from a validated 18-character GB 32100-2015 USCC.
#derive(Eq, Debug)
pub(all) struct Uscc {
  normalized : String
  authority_code : Char
  authority_name : String
  category_code : Char
  category_name : String
  area_code : String
  province_code : String
  province_name : String
  org_code : String
  check_char : Char
}

///|
/// GB 32100-2015 base-31 alphabet (excludes easily confused letters I, O, Z, S, V).
let uscc_alphabet : FixedArray[Char] = [
  '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F',
  'G', 'H', 'J', 'K', 'L', 'M', 'N', 'P', 'Q', 'R', 'T', 'U', 'W', 'X', 'Y',
]

///|
/// GB 32100-2015 positional weights: 3^i mod 31 for i = 0..16.
let uscc_weights : FixedArray[Int32] = [
  1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28,
]

///|
/// GB 11714-1997 organization code weights for positions 0..7.
let org_weights : FixedArray[Int32] = [3, 7, 9, 10, 5, 8, 4, 2]

///|
fn to_ascii_upper(c : Char) -> Char {
  if c >= 'a' && c <= 'z' {
    Int32::unsafe_to_char(c.to_int() - 32)
  } else {
    c
  }
}

///|
fn uscc_char_value(c : Char) -> Int32? {
  let u = to_ascii_upper(c)
  for i = 0; i < uscc_alphabet.length(); i = i + 1 {
    if uscc_alphabet[i] == u {
      return Some(i)
    }
  }
  None
}

///|
fn org_char_value(c : Char) -> Int32? {
  let u = to_ascii_upper(c)
  if u >= '0' && u <= '9' {
    Some(u.to_int() - '0'.to_int())
  } else if u >= 'A' && u <= 'Z' {
    Some(u.to_int() - 'A'.to_int() + 10)
  } else {
    None
  }
}

///|
/// Look up the GB 32100-2015 registration management authority name.
pub fn authority_name(code : Char) -> String? {
  match to_ascii_upper(code) {
    '1' => Some("机构编制")
    '2' => Some("外交")
    '3' => Some("司法行政")
    '4' => Some("文化")
    '5' => Some("民政")
    '6' => Some("旅游")
    '7' => Some("宗教")
    '8' => Some("工会")
    '9' => Some("工商/市场监管")
    'A' => Some("中央军委改革和编制办公室")
    'N' => Some("农业农村")
    'Y' => Some("其他")
    _ => None
  }
}

///|
/// Look up the GB 32100-2015 entity category name for `(authority_code, category_code)`.
pub fn category_name(authority : Char, category : Char) -> String? {
  let a = to_ascii_upper(authority)
  let c = to_ascii_upper(category)
  match (a, c) {
    ('1', '1') => Some("机关")
    ('1', '2') => Some("事业单位")
    ('1', '3') => Some("中央编办直接管理机构编制的群众团体")
    ('1', '9') => Some("其他")
    ('2', '1') => Some("外国常驻新闻机构")
    ('2', '9') => Some("其他")
    ('3', '1') => Some("律师执业机构")
    ('3', '2') => Some("公证处")
    ('3', '3') => Some("基层法律服务所")
    ('3', '4') => Some("司法鉴定机构")
    ('3', '5') => Some("仲裁委员会")
    ('3', '9') => Some("其他")
    ('4', '1') => Some("外国在华文化中心")
    ('4', '9') => Some("其他")
    ('5', '1') => Some("社会团体")
    ('5', '2') => Some("民办非企业单位")
    ('5', '3') => Some("基金会")
    ('5', '4') => Some("村民委员会")
    ('5', '5') => Some("居民委员会")
    ('5', '9') => Some("其他")
    ('6', '1') => Some("外国旅游部门常驻代表机构")
    ('6', '2') => Some("港澳台地区旅游部门常驻内地代表机构")
    ('6', '9') => Some("其他")
    ('7', '1') => Some("宗教活动场所")
    ('7', '2') => Some("宗教院校")
    ('7', '9') => Some("其他")
    ('8', '1') => Some("基层工会")
    ('8', '9') => Some("其他")
    ('9', '1') => Some("企业")
    ('9', '2') => Some("个体工商户")
    ('9', '3') => Some("农民专业合作社")
    ('A', '1') => Some("军队事业单位")
    ('A', '9') => Some("其他")
    ('N', '1') => Some("组级集体经济组织")
    ('N', '2') => Some("村级集体经济组织")
    ('N', '3') => Some("乡镇级集体经济组织")
    ('N', '9') => Some("其他")
    ('Y', '1') => Some("其他")
    _ => None
  }
}

///|
/// Compute the GB 32100-2015 MOD-31 check character for a 17-character body.
pub fn compute_check_char(body17 : String) -> Result[Char, UsccError] {
  let chars = body17.iter().collect()
  if chars.length() != 17 {
    return Err(InvalidLength(chars.length()))
  }
  let mut sum = 0
  for i = 0; i < 17; i = i + 1 {
    match uscc_char_value(chars[i]) {
      Some(v) => sum = sum + v * uscc_weights[i]
      None => return Err(InvalidCharacter(i, chars[i]))
    }
  }
  let check_idx = (31 - sum % 31) % 31
  Ok(uscc_alphabet[check_idx])
}

///|
/// Validate and parse an 18-character GB 32100-2015 Unified Social Credit Code.
pub fn parse(input : String) -> Result[Uscc, UsccError] {
  let chars = input.iter().collect()
  if chars.length() != 18 {
    return Err(InvalidLength(chars.length()))
  }
  let norm : Array[Char] = Array(capacity=18)
  let mut sum = 0
  for i = 0; i < 18; i = i + 1 {
    let u = to_ascii_upper(chars[i])
    match uscc_char_value(u) {
      Some(v) => {
        norm.push(u)
        if i < 17 {
          sum = sum + v * uscc_weights[i]
        }
      }
      None => return Err(InvalidCharacter(i, chars[i]))
    }
  }
  let auth_code = norm[0]
  let auth_name = match authority_name(auth_code) {
    Some(n) => n
    None => return Err(InvalidRegistrationAuthority(auth_code))
  }
  let cat_code = norm[1]
  let cat_name = match category_name(auth_code, cat_code) {
    Some(n) => n
    None => return Err(InvalidEntityCategory(auth_code, cat_code))
  }
  // Positions 2..7 must be ASCII digits forming a valid administrative division.
  for i = 2; i < 8; i = i + 1 {
    if norm[i] < '0' || norm[i] > '9' {
      return Err(InvalidCharacter(i, chars[i]))
    }
  }
  let area_code = String::from_array(norm[2:8])
  let prov_code = String::from_array([norm[2], norm[3]])
  // State Council USCC Scheme: national-level registration authorities use area_code `100000`.
  let prov_name = if area_code == "100000" {
    "国家级登记机关"
  } else {
    match @cnid.province_name(prov_code) {
      Some(n) => n
      None => return Err(InvalidProvinceCode(prov_code))
    }
  }
  let org_code = String::from_array(norm[8:17])
  let expected_check = uscc_alphabet[(31 - sum % 31) % 31]
  let actual_check = norm[17]
  if actual_check != expected_check {
    return Err(ChecksumMismatch(expected_check, actual_check))
  }
  // GB 32100-2015 §4.2.4: embedded 9-char organization code must also satisfy GB 11714-1997.
  if !is_valid_org_code(org_code) {
    return Err(InvalidOrgCode(org_code))
  }
  Ok({
    normalized: String::from_array(norm),
    authority_code: auth_code,
    authority_name: auth_name,
    category_code: cat_code,
    category_name: cat_name,
    area_code,
    province_code: prov_code,
    province_name: prov_name,
    org_code,
    check_char: actual_check,
  })
}

///|
/// Return `true` if `input` is a valid GB 32100-2015 Unified Social Credit Code.
pub fn is_valid(input : String) -> Bool {
  match parse(input) {
    Ok(_) => true
    Err(_) => false
  }
}

///|
/// Validate a GB 11714-1997 9-character Organization Code (accepts optional
/// hyphen before the check digit, e.g., `70846113-6` or `708461136`).
pub fn is_valid_org_code(input : String) -> Bool {
  let raw = input.iter().collect()
  let chars : Array[Char] = if raw.length() == 10 && raw[8] == '-' {
    let out : Array[Char] = Array(capacity=9)
    for i = 0; i < 8; i = i + 1 {
      out.push(to_ascii_upper(raw[i]))
    }
    out.push(to_ascii_upper(raw[9]))
    out
  } else if raw.length() == 9 {
    let out : Array[Char] = Array(capacity=9)
    for i = 0; i < 9; i = i + 1 {
      out.push(to_ascii_upper(raw[i]))
    }
    out
  } else {
    return false
  }
  let mut sum = 0
  for i = 0; i < 8; i = i + 1 {
    match org_char_value(chars[i]) {
      Some(v) => sum = sum + v * org_weights[i]
      None => return false
    }
  }
  let c9 = 11 - sum % 11
  let expected = if c9 == 10 {
    'X'
  } else if c9 == 11 {
    '0'
  } else {
    Int32::unsafe_to_char('0'.to_int() + c9)
  }
  chars[8] == expected
}

///|
/// Mask an 18-character USCC keeping the first 4 and last 4 characters
/// (e.g., `9144**********136T`).
pub fn mask(input : String) -> String {
  let chars = input.iter().collect()
  let n = chars.length()
  if n == 18 {
    let buf = StringBuilder(capacity=18)
    for i = 0; i < 4; i = i + 1 {
      buf.write_char(to_ascii_upper(chars[i]))
    }
    buf.write_string("**********")
    for i = 14; i < 18; i = i + 1 {
      buf.write_char(to_ascii_upper(chars[i]))
    }
    buf.to_string()
  } else if n <= 4 {
    "*".repeat(n)
  } else {
    let buf = StringBuilder(capacity=n)
    buf.write_char(chars[0])
    buf.write_char(chars[1])
    for _i = 2; _i < n - 2; _i = _i + 1 {
      buf.write_char('*')
    }
    buf.write_char(chars[n - 2])
    buf.write_char(chars[n - 1])
    buf.to_string()
  }
}
