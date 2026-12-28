///|
/// Gender encoded in the 17th digit (sequence code) of a GB 11643-1999 ID.
#derive(Eq, Debug)
pub(all) enum Gender {
  Male
  Female
}

///|
/// Structured error returned when a resident identity number fails validation.
#derive(Eq, Debug)
pub(all) enum IdError {
  InvalidLength(Int32)
  InvalidCharacter(Int32, Char)
  InvalidProvinceCode(String)
  InvalidAreaCode(String)
  InvalidBirthDate(Int32, Int32, Int32)
  ChecksumMismatch(Char, Char)
}

///|
/// Parsed metadata extracted from a validated 18-digit GB 11643-1999 ID.
#derive(Eq, Debug)
pub(all) struct ResidentId {
  normalized : String
  area_code : String
  province_code : String
  province_name : String
  birth_year : Int32
  birth_month : Int32
  birth_day : Int32
  sequence_code : String
  gender : Gender
  check_digit : Char
}

///|
let id_weights : FixedArray[Int32] = [
  7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2,
]

///|
let id_check_chars : FixedArray[Char] = [
  '1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2',
]

///|
/// Look up the Chinese provincial administrative division name (GB/T 2260)
/// for a 2-digit province prefix.
pub fn province_name(code : String) -> String? {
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
    "71" => Some("台湾省")
    "81" => Some("香港特别行政区")
    "82" => Some("澳门特别行政区")
    "83" => Some("台湾地区")
    _ => None
  }
}

///|
/// Return true when `year` is a Gregorian leap year.
pub fn is_leap_year(year : Int32) -> Bool {
  (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

///|
/// Return the number of days in `(year, month)` or `0` for invalid months.
pub fn days_in_month(year : Int32, month : Int32) -> Int32 {
  match month {
    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31
    4 | 6 | 9 | 11 => 30
    2 => if is_leap_year(year) { 29 } else { 28 }
    _ => 0
  }
}

///|
/// Validate that `(year, month, day)` is a plausible Gregorian birth date.
pub fn is_valid_birth_date(year : Int32, month : Int32, day : Int32) -> Bool {
  if year < 1850 || year > 2099 {
    return false
  }
  let max_day = days_in_month(year, month)
  max_day > 0 && day >= 1 && day <= max_day
}

///|
fn digit_value(c : Char) -> Int32? {
  if c >= '0' && c <= '9' {
    Some(c.to_int() - '0'.to_int())
  } else {
    None
  }
}

///|
fn parse_digits(chars : Array[Char], start : Int32, len : Int32) -> Int32 {
  let mut acc = 0
  for i = 0; i < len; i = i + 1 {
    acc = acc * 10 + (chars[start + i].to_int() - '0'.to_int())
  }
  acc
}

///|
/// Compute the ISO 7064:1983 MOD 11-2 check digit for a 17-digit ID body.
pub fn compute_check_digit(body17 : String) -> Result[Char, IdError] {
  let chars = body17.iter().collect()
  if chars.length() != 17 {
    return Err(InvalidLength(chars.length()))
  }
  let mut sum = 0
  for i = 0; i < 17; i = i + 1 {
    match digit_value(chars[i]) {
      Some(d) => sum = sum + d * id_weights[i]
      None => return Err(InvalidCharacter(i, chars[i]))
    }
  }
  Ok(id_check_chars[sum % 11])
}

///|
/// Validate and parse an 18-character GB 11643-1999 Resident Identity Number.
/// Accepts lowercase `'x'` in position 18 and normalizes it to `'X'`.
pub fn parse(input : String) -> Result[ResidentId, IdError] {
  let chars = input.iter().collect()
  if chars.length() != 18 {
    return Err(InvalidLength(chars.length()))
  }
  let mut sum = 0
  for i = 0; i < 17; i = i + 1 {
    match digit_value(chars[i]) {
      Some(d) => sum = sum + d * id_weights[i]
      None => return Err(InvalidCharacter(i, chars[i]))
    }
  }
  let raw_check = chars[17]
  let actual_check = if raw_check == 'x' {
    'X'
  } else if (raw_check >= '0' && raw_check <= '9') || raw_check == 'X' {
    raw_check
  } else {
    return Err(InvalidCharacter(17, raw_check))
  }
  let area_code = String::from_array(chars[0:6])
  let province_code = String::from_array([chars[0], chars[1]])
  let prov_name = match province_name(province_code) {
    Some(name) => name
    None => return Err(InvalidProvinceCode(province_code))
  }
  // GB 11643-1999 county-level 6-digit address check vs HMT Residence Permits (810000/820000/830000).
  let is_hmt_prefix = province_code == "81" ||
    province_code == "82" ||
    province_code == "83"
  let suffix4 = String::from_array(chars[2:6])
  if is_hmt_prefix {
    if suffix4 != "0000" {
      return Err(InvalidAreaCode(area_code))
    }
  } else if suffix4 == "0000" {
    return Err(InvalidAreaCode(area_code))
  }
  let year = parse_digits(chars, 6, 4)
  let month = parse_digits(chars, 10, 2)
  let day = parse_digits(chars, 12, 2)
  if !is_valid_birth_date(year, month, day) {
    return Err(InvalidBirthDate(year, month, day))
  }
  let expected_check = id_check_chars[sum % 11]
  if actual_check != expected_check {
    return Err(ChecksumMismatch(expected_check, actual_check))
  }
  let sequence_code = String::from_array(chars[14:17])
  let gender_digit = chars[16].to_int() - '0'.to_int()
  let gender = if gender_digit % 2 == 1 { Male } else { Female }
  let buf = StringBuilder(capacity=18)
  for i = 0; i < 17; i = i + 1 {
    buf.write_char(chars[i])
  }
  buf.write_char(actual_check)
  Ok({
    normalized: buf.to_string(),
    area_code,
    province_code,
    province_name: prov_name,
    birth_year: year,
    birth_month: month,
    birth_day: day,
    sequence_code,
    gender,
    check_digit: actual_check,
  })
}

///|
/// Return `true` if `input` is a valid 18-digit GB 11643-1999 ID number.
pub fn is_valid(input : String) -> Bool {
  match parse(input) {
    Ok(_) => true
    Err(_) => false
  }
}

///|
/// Upgrade a legacy 15-digit first-generation Chinese ID number to a valid
/// 18-digit GB 11643-1999 ID number (including the `996..999` centenarian rule).
pub fn upgrade_15_to_18(id15 : String) -> Result[ResidentId, IdError] {
  let chars = id15.iter().collect()
  if chars.length() != 15 {
    return Err(InvalidLength(chars.length()))
  }
  for i = 0; i < 15; i = i + 1 {
    if digit_value(chars[i]) is None {
      return Err(InvalidCharacter(i, chars[i]))
    }
  }
  let seq = String::from_array(chars[12:15])
  let century = if seq == "996" || seq == "997" || seq == "998" || seq == "999" {
    "18"
  } else {
    "19"
  }
  let body_buf = StringBuilder(capacity=17)
  for i = 0; i < 6; i = i + 1 {
    body_buf.write_char(chars[i])
  }
  body_buf.write_string(century)
  for i = 6; i < 15; i = i + 1 {
    body_buf.write_char(chars[i])
  }
  let body17 = body_buf.to_string()
  match compute_check_digit(body17) {
    Ok(check) => parse(body17 + check.to_string())
    Err(e) => Err(e)
  }
}

///|
/// Mask a validated or raw 18-digit ID keeping the first 6 and last 4 characters
/// (e.g., `110105********002X`). Falls back to generic masking for other lengths.
pub fn mask(input : String) -> String {
  let chars = input.iter().collect()
  let n = chars.length()
  if n == 18 {
    let buf = StringBuilder(capacity=18)
    for i = 0; i < 6; i = i + 1 {
      buf.write_char(chars[i])
    }
    buf.write_string("********")
    for i = 14; i < 18; i = i + 1 {
      buf.write_char(if i == 17 && chars[i] == 'x' { 'X' } else { chars[i] })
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
