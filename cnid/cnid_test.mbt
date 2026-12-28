///|
test "parse official GB 11643-1999 sample with X checksum" {
  let res = @cnid.parse("11010519491231002X")
  guard res is Ok(info) else { fail("expected valid ID") }
  assert_eq(info.normalized, "11010519491231002X")
  assert_eq(info.area_code, "110105")
  assert_eq(info.province_code, "11")
  assert_eq(info.province_name, "北京市")
  assert_eq(info.birth_year, 1949)
  assert_eq(info.birth_month, 12)
  assert_eq(info.birth_day, 31)
  assert_eq(info.sequence_code, "002")
  assert_eq(info.gender, @cnid.Female)
  assert_eq(info.check_digit, 'X')
}

///|
test "parse lowercase x normalizes to uppercase X" {
  let res = @cnid.parse("11010519491231002x")
  guard res is Ok(info) else { fail("expected lowercase x to be accepted") }
  assert_eq(info.normalized, "11010519491231002X")
  assert_eq(info.check_digit, 'X')
}

///|
test "parse historical GB 11643 sample and male gender" {
  let res = @cnid.parse("440524188001010014")
  guard res is Ok(info) else { fail("expected historical ID to be valid") }
  assert_eq(info.province_name, "广东省")
  assert_eq(info.birth_year, 1880)
  assert_eq(info.birth_month, 1)
  assert_eq(info.birth_day, 1)
  assert_eq(info.gender, @cnid.Male)
}

///|
test "leap year birth date validation" {
  // 2000 is leap year (divisible by 400)
  let c2000 = @cnid.compute_check_digit("31010120000229001").unwrap()
  assert_true(@cnid.is_valid("31010120000229001" + c2000.to_string()))
  // 1900 is NOT a leap year (century not divisible by 400)
  let c1900 = @cnid.compute_check_digit("31010119000229001").unwrap()
  assert_eq(
    @cnid.parse("31010119000229001" + c1900.to_string()),
    Err(@cnid.InvalidBirthDate(1900, 2, 29)),
  )
  // 2023 is NOT a leap year
  let c2023 = @cnid.compute_check_digit("31010120230229001").unwrap()
  assert_eq(
    @cnid.parse("31010120230229001" + c2023.to_string()),
    Err(@cnid.InvalidBirthDate(2023, 2, 29)),
  )
  // 2024 is leap year
  let c2024 = @cnid.compute_check_digit("31010120240229002").unwrap()
  assert_true(@cnid.is_valid("31010120240229002" + c2024.to_string()))
  // April 31 is invalid
  let c_apr31 = @cnid.compute_check_digit("31010119990431001").unwrap()
  assert_eq(
    @cnid.parse("31010119990431001" + c_apr31.to_string()),
    Err(@cnid.InvalidBirthDate(1999, 4, 31)),
  )
}

///|
test "reject invalid length, characters, province, and checksum" {
  assert_eq(@cnid.parse("11010519491231002"), Err(@cnid.InvalidLength(17)))
  assert_eq(@cnid.parse("11010519491231002X1"), Err(@cnid.InvalidLength(19)))
  assert_eq(
    @cnid.parse("11010A19491231002X"),
    Err(@cnid.InvalidCharacter(5, 'A')),
  )
  assert_eq(
    @cnid.parse("11010519491231002Z"),
    Err(@cnid.InvalidCharacter(17, 'Z')),
  )
  assert_eq(
    @cnid.parse("99010519491231002X"),
    Err(@cnid.InvalidProvinceCode("99")),
  )
  assert_eq(
    @cnid.parse("110105194912310029"),
    Err(@cnid.ChecksumMismatch('X', '9')),
  )
  // Provincial aggregate code 110000 rejected; HMT 810000 accepted while 810101 rejected
  assert_eq(
    @cnid.parse("110000200001010019"),
    Err(@cnid.InvalidAreaCode("110000")),
  )
  let hmt_chk = @cnid.compute_check_digit("81000019900101001").unwrap()
  assert_true(@cnid.is_valid("81000019900101001" + hmt_chk.to_string()))
  let bad_hmt = @cnid.compute_check_digit("81010119900101001").unwrap()
  assert_eq(
    @cnid.parse("81010119900101001" + bad_hmt.to_string()),
    Err(@cnid.InvalidAreaCode("810101")),
  )
}

///|
test "upgrade 15-digit first-generation ID including centenarian rule" {
  let res = @cnid.upgrade_15_to_18("110105491231002")
  guard res is Ok(info) else { fail("expected 15-to-18 upgrade success") }
  assert_eq(info.normalized, "11010519491231002X")
  assert_eq(info.birth_year, 1949)
  // Centenarian rule: sequence 996..999 maps to 18xx
  let cent = @cnid.upgrade_15_to_18("110105980101996")
  guard cent is Ok(cinfo) else { fail("expected centenarian upgrade success") }
  assert_eq(cinfo.birth_year, 1898)
  assert_eq(cinfo.gender, @cnid.Female)
  assert_true(@cnid.is_valid(cinfo.normalized))
  // Invalid 15-digit input
  assert_eq(@cnid.upgrade_15_to_18("12345"), Err(@cnid.InvalidLength(5)))
}

///|
test "all provincial codes lookup and mask helper" {
  assert_eq(@cnid.province_name("11"), Some("北京市"))
  assert_eq(@cnid.province_name("31"), Some("上海市"))
  assert_eq(@cnid.province_name("44"), Some("广东省"))
  assert_eq(@cnid.province_name("50"), Some("重庆市"))
  assert_eq(@cnid.province_name("65"), Some("新疆维吾尔自治区"))
  assert_eq(@cnid.province_name("81"), Some("香港特别行政区"))
  assert_eq(@cnid.province_name("82"), Some("澳门特别行政区"))
  assert_eq(@cnid.province_name("83"), Some("台湾地区"))
  assert_eq(@cnid.province_name("00"), None)
  assert_eq(@cnid.mask("11010519491231002x"), "110105********002X")
  assert_eq(@cnid.mask("1234"), "****")
}

///|
test "single-digit perturbation always fails checksum" {
  let valid = "11010519491231002X"
  let chars = valid.iter().collect()
  for pos = 0; pos < 17; pos = pos + 1 {
    let orig = chars[pos]
    let flipped = if orig == '9' {
      '0'
    } else {
      Int32::unsafe_to_char(orig.to_int() + 1)
    }
    chars[pos] = flipped
    let mutated = String::from_array(chars)
    assert_false(@cnid.is_valid(mutated))
    chars[pos] = orig
  }
}
