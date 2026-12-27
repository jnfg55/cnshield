///|
/// Error returned when parsing Chinese uppercase financial RMB text fails.
#derive(Eq, Debug)
pub(all) enum RmbError {
  EmptyInput
  UnexpectedCharacter(Int32, Char)
  InvalidStructure(String)
  Overflow
}

///|
let rmb_digits : FixedArray[Char] = [
  '零', '壹', '贰', '叁', '肆', '伍', '陆', '柒', '捌', '玖',
]

///|
let rmb_small_units : FixedArray[String] = ["", "拾", "佰", "仟"]

///|
let rmb_section_units : FixedArray[String] = ["", "万", "亿", "兆", "京"]

///|
fn write_section(buf : StringBuilder, section : Int32) -> Unit {
  let d3 = section / 1000
  let d2 = section / 100 % 10
  let d1 = section / 10 % 10
  let d0 = section % 10
  let ds : FixedArray[Int32] = [d3, d2, d1, d0]
  let mut started = false
  let mut pending_zero = false
  for i = 0; i < 4; i = i + 1 {
    let d = ds[i]
    let unit_idx = 3 - i
    if d == 0 {
      if started {
        pending_zero = true
      }
    } else {
      if pending_zero {
        buf.write_char('零')
        pending_zero = false
      }
      buf.write_char(rmb_digits[d])
      buf.write_string(rmb_small_units[unit_idx])
      started = true
    }
  }
}

///|
/// Convert an exact amount in RMB cents (`分`, `Int64`) into standard PBOC
/// Chinese financial uppercase notation (人民币大写金额).
///
/// Examples:
/// - `0L` -> `"零元整"`
/// - `1234567L` -> `"壹万贰仟叁佰肆拾伍元陆角柒分"`
/// - `10005L` -> `"壹佰元零伍分"`
/// - `-5000L` -> `"负伍拾元整"`
pub fn rmb_to_upper(cents : Int64) -> String {
  if cents == 0L {
    return "零元整"
  }
  let negative = cents < 0L
  // Handle Int64::min_value safely without signed overflow using UInt64.
  let abs_u : UInt64 = if negative {
    (0L - cents).reinterpret_as_uint64()
  } else {
    cents.reinterpret_as_uint64()
  }
  let yuan_u = abs_u / 100UL
  let jiao = (abs_u / 10UL % 10UL).to_int()
  let fen = (abs_u % 10UL).to_int()
  let buf = StringBuilder(capacity=32)
  if negative {
    buf.write_char('负')
  }
  if yuan_u > 0UL {
    let sections : Array[Int32] = Array(capacity=5)
    let mut rem = yuan_u
    while rem > 0UL {
      sections.push((rem % 10000UL).to_int())
      rem = rem / 10000UL
    }
    let mut written_any = false
    let mut skipped_zero_section = false
    for idx = sections.length() - 1; idx >= 0; idx = idx - 1 {
      let g = sections[idx]
      if g == 0 {
        if written_any {
          skipped_zero_section = true
        }
      } else {
        if written_any && (skipped_zero_section || g < 1000) {
          buf.write_char('零')
        }
        write_section(buf, g)
        buf.write_string(rmb_section_units[idx])
        written_any = true
        skipped_zero_section = false
      }
    }
    buf.write_char('元')
    if jiao == 0 && fen == 0 {
      buf.write_char('整')
    } else if jiao > 0 && fen == 0 {
      buf.write_char(rmb_digits[jiao])
      buf.write_string("角整")
    } else if jiao > 0 && fen > 0 {
      buf.write_char(rmb_digits[jiao])
      buf.write_char('角')
      buf.write_char(rmb_digits[fen])
      buf.write_char('分')
    } else {
      buf.write_char('零')
      buf.write_char(rmb_digits[fen])
      buf.write_char('分')
    }
  } else if jiao > 0 && fen == 0 {
    buf.write_char(rmb_digits[jiao])
    buf.write_string("角整")
  } else if jiao > 0 && fen > 0 {
    buf.write_char(rmb_digits[jiao])
    buf.write_char('角')
    buf.write_char(rmb_digits[fen])
    buf.write_char('分')
  } else {
    buf.write_char(rmb_digits[fen])
    buf.write_char('分')
  }
  buf.to_string()
}

///|
fn rmb_digit_val(c : Char) -> Int32? {
  match c {
    '零' | '〇' => Some(0)
    '壹' | '一' => Some(1)
    '贰' | '貳' | '二' => Some(2)
    '叁' | '參' | '三' => Some(3)
    '肆' | '四' => Some(4)
    '伍' | '五' => Some(5)
    '陆' | '陸' | '六' => Some(6)
    '柒' | '七' => Some(7)
    '捌' | '八' => Some(8)
    '玖' | '九' => Some(9)
    _ => None
  }
}

///|
fn checked_add_u64(a : UInt64, b : UInt64) -> UInt64? {
  let max_pos : UInt64 = 9223372036854775807UL
  if a > max_pos - b {
    None
  } else {
    Some(a + b)
  }
}

///|
fn checked_mul_u64(a : UInt64, b : UInt64) -> UInt64? {
  let max_pos : UInt64 = 9223372036854775807UL
  if a == 0UL || b == 0UL {
    return Some(0UL)
  }
  if a > max_pos / b {
    None
  } else {
    Some(a * b)
  }
}

///|
/// Parse standard Chinese financial uppercase RMB notation back into exact
/// cents (`分`, `Int64`). Accepts optional leading `"人民币"` / `"负"`,
/// `"元"` or `"圆"`, and `"整"` or `"正"`.
pub fn upper_to_cents(input : String) -> Result[Int64, RmbError] {
  let raw = input.iter().collect()
  let chars : Array[Char] = Array(capacity=raw.length())
  for i = 0; i < raw.length(); i = i + 1 {
    let c = raw[i]
    if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
      chars.push(c)
    }
  }
  if chars.length() == 0 {
    return Err(EmptyInput)
  }
  let mut idx = 0
  if chars.length() >= 3 &&
    chars[0] == '人' &&
    chars[1] == '民' &&
    chars[2] == '币' {
    idx = 3
  }
  let mut negative = false
  if idx < chars.length() && chars[idx] == '负' {
    negative = true
    idx = idx + 1
  }
  if idx >= chars.length() {
    return Err(InvalidStructure("missing amount body"))
  }
  // Parse integer part up to 元/圆 (or whole string if no 元/圆 and ends in 角/分).
  let mut total_yuan : UInt64 = 0UL
  let mut section_acc : UInt64 = 0UL
  let mut pending_digit : Int32? = None
  let mut seen_yuan = false
  let mut jiao_val : Int32 = 0
  let mut fen_val : Int32 = 0
  let mut seen_jiao = false
  let mut seen_fen = false
  let mut seen_any_value = false
  while idx < chars.length() {
    let c = chars[idx]
    if c == '整' || c == '正' {
      if idx != chars.length() - 1 {
        return Err(InvalidStructure("整/正 must appear at the end"))
      }
      if seen_fen {
        return Err(InvalidStructure("整/正 cannot follow 分"))
      }
      idx = idx + 1
      break
    }
    if !seen_yuan {
      if c == '元' || c == '圆' {
        match pending_digit {
          Some(d) => {
            section_acc = match checked_add_u64(section_acc, d.to_uint64()) {
              Some(v) => v
              None => return Err(Overflow)
            }
            pending_digit = None
          }
          None => ()
        }
        total_yuan = match checked_add_u64(total_yuan, section_acc) {
          Some(v) => v
          None => return Err(Overflow)
        }
        section_acc = 0UL
        seen_yuan = true
        idx = idx + 1
        continue
      }
      if c == '角' || c == '分' {
        if total_yuan > 0UL || section_acc > 0UL {
          return Err(InvalidStructure("missing 元 before 角/分"))
        }
        let d = match pending_digit {
          Some(v) => v
          None => return Err(InvalidStructure("missing digit before 角/分"))
        }
        pending_digit = None
        if c == '角' {
          if seen_jiao || seen_fen {
            return Err(InvalidStructure("duplicate or misplaced 角"))
          }
          jiao_val = d
          seen_jiao = true
        } else {
          if seen_fen {
            return Err(InvalidStructure("duplicate 分"))
          }
          fen_val = d
          seen_fen = true
        }
        seen_any_value = true
        seen_yuan = true
        idx = idx + 1
        continue
      }
      match rmb_digit_val(c) {
        Some(d) => {
          seen_any_value = true
          if d == 0 {
            if pending_digit is Some(_) {
              return Err(InvalidStructure("unexpected 零 after digit"))
            }
          } else {
            if pending_digit is Some(_) {
              return Err(InvalidStructure("adjacent digits without unit"))
            }
            pending_digit = Some(d)
          }
          idx = idx + 1
          continue
        }
        None => ()
      }
      match c {
        '拾' | '十' => {
          let d = match pending_digit {
            Some(v) => v
            None => 1
          }
          pending_digit = None
          seen_any_value = true
          section_acc = match
            checked_add_u64(section_acc, (d * 10).to_uint64()) {
            Some(v) => v
            None => return Err(Overflow)
          }
        }
        '佰' | '百' => {
          let d = match pending_digit {
            Some(v) => v
            None => return Err(InvalidStructure("missing digit before 佰"))
          }
          pending_digit = None
          section_acc = match
            checked_add_u64(section_acc, (d * 100).to_uint64()) {
            Some(v) => v
            None => return Err(Overflow)
          }
        }
        '仟' | '千' => {
          let d = match pending_digit {
            Some(v) => v
            None => return Err(InvalidStructure("missing digit before 仟"))
          }
          pending_digit = None
          section_acc = match
            checked_add_u64(section_acc, (d * 1000).to_uint64()) {
            Some(v) => v
            None => return Err(Overflow)
          }
        }
        '万' | '萬' | '亿' | '億' | '兆' | '京' => {
          let mult : UInt64 = match c {
            '万' | '萬' => 10000UL
            '亿' | '億' => 100000000UL
            '兆' => 1000000000000UL
            _ => 10000000000000000UL
          }
          match pending_digit {
            Some(d) => {
              section_acc = match checked_add_u64(section_acc, d.to_uint64()) {
                Some(v) => v
                None => return Err(Overflow)
              }
              pending_digit = None
            }
            None => ()
          }
          if section_acc == 0UL {
            return Err(InvalidStructure("empty section before large unit"))
          }
          let scaled = match checked_mul_u64(section_acc, mult) {
            Some(v) => v
            None => return Err(Overflow)
          }
          total_yuan = match checked_add_u64(total_yuan, scaled) {
            Some(v) => v
            None => return Err(Overflow)
          }
          section_acc = 0UL
        }
        _ => return Err(UnexpectedCharacter(idx, c))
      }
      idx = idx + 1
    } else {
      // Fractional part after 元/圆
      match rmb_digit_val(c) {
        Some(d) => {
          seen_any_value = true
          if d == 0 {
            if pending_digit is Some(_) {
              return Err(InvalidStructure("unexpected 零 in fractional part"))
            }
          } else {
            if pending_digit is Some(_) {
              return Err(InvalidStructure("adjacent fractional digits"))
            }
            pending_digit = Some(d)
          }
          idx = idx + 1
        }
        None =>
          match c {
            '角' => {
              if seen_jiao || seen_fen {
                return Err(InvalidStructure("duplicate or misplaced 角"))
              }
              let d = match pending_digit {
                Some(v) => v
                None => return Err(InvalidStructure("missing digit before 角"))
              }
              pending_digit = None
              jiao_val = d
              seen_jiao = true
              idx = idx + 1
            }
            '分' => {
              if seen_fen {
                return Err(InvalidStructure("duplicate 分"))
              }
              let d = match pending_digit {
                Some(v) => v
                None => return Err(InvalidStructure("missing digit before 分"))
              }
              pending_digit = None
              fen_val = d
              seen_fen = true
              idx = idx + 1
            }
            _ => return Err(UnexpectedCharacter(idx, c))
          }
      }
    }
  }
  if !seen_any_value || !seen_yuan || pending_digit is Some(_) {
    return Err(InvalidStructure("incomplete RMB amount"))
  }
  let yuan_cents = match checked_mul_u64(total_yuan, 100UL) {
    Some(v) => v
    None => return Err(Overflow)
  }
  let frac_cents = (jiao_val * 10 + fen_val).to_uint64()
  let total_cents_u = match checked_add_u64(yuan_cents, frac_cents) {
    Some(v) => v
    None => return Err(Overflow)
  }
  let signed = total_cents_u.reinterpret_as_int64()
  Ok(if negative { 0L - signed } else { signed })
}
