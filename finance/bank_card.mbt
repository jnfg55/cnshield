///|
/// Recognized payment card network inferred from BIN (Bank Identification Number).
#derive(Eq, Debug)
pub(all) enum CardNetwork {
  UnionPay
  Visa
  Mastercard
  Amex
  Jcb
  Unknown
}

///|
/// Structured validation error for bank card numbers.
#derive(Eq, Debug)
pub(all) enum BankCardError {
  InvalidLength(Int32)
  InvalidCharacter(Int32, Char)
  LuhnCheckFailed
  DegenerateDigits
}

///|
/// Validated bank card metadata.
#derive(Eq, Debug)
pub(all) struct BankCard {
  normalized : String
  network : CardNetwork
  bin : String
  last4 : String
}

///|
fn strip_card_separators(input : String) -> Result[Array[Char], BankCardError] {
  let chars = input.iter().collect()
  let digits : Array[Char] = Array(capacity=chars.length())
  for i = 0; i < chars.length(); i = i + 1 {
    let c = chars[i]
    if c == ' ' || c == '-' {
      continue
    }
    if c >= '0' && c <= '9' {
      digits.push(c)
    } else {
      return Err(InvalidCharacter(i, c))
    }
  }
  Ok(digits)
}

///|
/// Compute the ISO/IEC 7812 Luhn Mod-10 check digit for a numeric payload
/// (the card number without its final check digit).
pub fn compute_luhn_check_digit(
  payload : String,
) -> Result[Char, BankCardError] {
  let digits = match strip_card_separators(payload) {
    Ok(d) => d
    Err(e) => return Err(e)
  }
  if digits.length() == 0 {
    return Err(InvalidLength(0))
  }
  let mut sum = 0
  let mut double_it = true
  for i = digits.length() - 1; i >= 0; i = i - 1 {
    let mut v = digits[i].to_int() - '0'.to_int()
    if double_it {
      v = v * 2
      if v > 9 {
        v = v - 9
      }
    }
    sum = sum + v
    double_it = !double_it
  }
  let check = (10 - sum % 10) % 10
  Ok(Int32::unsafe_to_char('0'.to_int() + check))
}

///|
/// Return `true` when `digits` satisfies the Luhn Mod-10 checksum.
pub fn luhn_valid(input : String) -> Bool {
  let digits = match strip_card_separators(input) {
    Ok(d) => d
    Err(_) => return false
  }
  let n = digits.length()
  if n < 2 {
    return false
  }
  let mut sum = 0
  let mut double_it = false
  for i = n - 1; i >= 0; i = i - 1 {
    let mut v = digits[i].to_int() - '0'.to_int()
    if double_it {
      v = v * 2
      if v > 9 {
        v = v - 9
      }
    }
    sum = sum + v
    double_it = !double_it
  }
  sum % 10 == 0
}

///|
fn parse_prefix_int(digits : Array[Char], len : Int32) -> Int32 {
  let mut acc = 0
  for i = 0; i < len; i = i + 1 {
    acc = acc * 10 + (digits[i].to_int() - '0'.to_int())
  }
  acc
}

///|
/// Infer payment card network from BIN prefix and digit length.
pub fn detect_card_network(digits : String) -> CardNetwork {
  let arr = match strip_card_separators(digits) {
    Ok(d) => d
    Err(_) => return Unknown
  }
  let n = arr.length()
  if n < 13 || n > 19 {
    return Unknown
  }
  let p1 = parse_prefix_int(arr, 1)
  let p2 = parse_prefix_int(arr, 2)
  let p4 = parse_prefix_int(arr, 4)
  if (p2 == 62 || p2 == 81) && n >= 16 && n <= 19 {
    UnionPay
  } else if p1 == 4 && (n == 13 || n == 16 || n == 19) {
    Visa
  } else if ((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720)) && n == 16 {
    Mastercard
  } else if (p2 == 34 || p2 == 37) && n == 15 {
    Amex
  } else if p4 >= 3528 && p4 <= 3589 && n >= 16 && n <= 19 {
    Jcb
  } else {
    Unknown
  }
}

///|
/// Validate and parse a bank card number (allows spaces or hyphens).
pub fn parse_bank_card(input : String) -> Result[BankCard, BankCardError] {
  let digits = match strip_card_separators(input) {
    Ok(d) => d
    Err(e) => return Err(e)
  }
  let n = digits.length()
  if n < 13 || n > 19 {
    return Err(InvalidLength(n))
  }
  // Reject degenerate all-identical digit strings (e.g. 0000000000000000) in
  // business validation while keeping pure `luhn_valid` strictly ISO 7812.
  let mut all_same = true
  for i = 1; i < n; i = i + 1 {
    if digits[i] != digits[0] {
      all_same = false
      break
    }
  }
  if all_same {
    return Err(DegenerateDigits)
  }
  let normalized = String::from_array(digits)
  if !luhn_valid(normalized) {
    return Err(LuhnCheckFailed)
  }
  let network = detect_card_network(normalized)
  let bin = String::from_array(digits[0:6])
  let last4 = String::from_array(digits[n - 4:n])
  Ok({ normalized, network, bin, last4, })
}

///|
/// Return `true` when `input` is a valid 13-to-19 digit Luhn bank card number.
pub fn is_valid_bank_card(input : String) -> Bool {
  match parse_bank_card(input) {
    Ok(_) => true
    Err(_) => false
  }
}

///|
/// Mask a bank card preserving the first 4 and last 4 digits.
pub fn mask_bank_card(input : String) -> String {
  let digits = match strip_card_separators(input) {
    Ok(d) => d
    Err(_) => input.iter().collect()
  }
  let n = digits.length()
  if n <= 8 {
    return "*".repeat(n)
  }
  let buf = StringBuilder(capacity=n)
  for i = 0; i < 4; i = i + 1 {
    buf.write_char(digits[i])
  }
  for _i = 4; _i < n - 4; _i = _i + 1 {
    buf.write_char('*')
  }
  for i = n - 4; i < n; i = i + 1 {
    buf.write_char(digits[i])
  }
  buf.to_string()
}
