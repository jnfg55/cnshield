///|
test "parse official GB 32100-2015 standard sample" {
  let res = @uscc.parse("91350100M000100Y43")
  guard res is Ok(info) else { fail("expected valid USCC") }
  assert_eq(info.normalized, "91350100M000100Y43")
  assert_eq(info.authority_code, '9')
  assert_eq(info.authority_name, "工商/市场监管")
  assert_eq(info.category_code, '1')
  assert_eq(info.category_name, "企业")
  assert_eq(info.area_code, "350100")
  assert_eq(info.province_code, "35")
  assert_eq(info.province_name, "福建省")
  assert_eq(info.org_code, "M000100Y4")
  assert_eq(info.check_char, '3')
}

///|
test "parse real public enterprise USCC and embedded GB 11714 org code" {
  let res = @uscc.parse("91440300708461136T")
  guard res is Ok(info) else { fail("expected valid enterprise USCC") }
  assert_eq(info.province_name, "广东省")
  assert_eq(info.category_name, "企业")
  assert_eq(info.org_code, "708461136")
  assert_true(@uscc.is_valid_org_code(info.org_code))
  assert_true(@uscc.is_valid_org_code("70846113-6"))
  assert_false(@uscc.is_valid_org_code("70846113-7"))
}

///|
test "lowercase input normalizes cleanly" {
  let res = @uscc.parse("91440300708461136t")
  guard res is Ok(info) else { fail("expected lowercase USCC to normalize") }
  assert_eq(info.normalized, "91440300708461136T")
}

///|
test "reject excluded GB 32100 letters I, O, Z, S, V" {
  assert_eq(
    @uscc.parse("91350100I000100Y43"),
    Err(@uscc.InvalidCharacter(8, 'I')),
  )
  assert_eq(
    @uscc.parse("91350100O000100Y43"),
    Err(@uscc.InvalidCharacter(8, 'O')),
  )
  assert_eq(
    @uscc.parse("91350100Z000100Y43"),
    Err(@uscc.InvalidCharacter(8, 'Z')),
  )
  assert_eq(
    @uscc.parse("91350100S000100Y43"),
    Err(@uscc.InvalidCharacter(8, 'S')),
  )
  assert_eq(
    @uscc.parse("91350100V000100Y43"),
    Err(@uscc.InvalidCharacter(8, 'V')),
  )
}

///|
test "reject invalid length, authority, category, province, and checksum" {
  assert_eq(@uscc.parse("91350100M000100Y4"), Err(@uscc.InvalidLength(17)))
  assert_eq(
    @uscc.parse("01350100M000100Y43"),
    Err(@uscc.InvalidRegistrationAuthority('0')),
  )
  assert_eq(
    @uscc.parse("95350100M000100Y43"),
    Err(@uscc.InvalidEntityCategory('9', '5')),
  )
  assert_eq(
    @uscc.parse("91990100M000100Y43"),
    Err(@uscc.InvalidProvinceCode("99")),
  )
  assert_eq(
    @uscc.parse("91350100M000100Y49"),
    Err(@uscc.ChecksumMismatch('3', '9')),
  )
}

///|
test "compute check char for non-enterprise entities (social org, public institution)" {
  // 51 = 民政 社会团体, 12 = 机构编制 事业单位 (both with valid GB 11714 org codes)
  let body1 = "51110000500001237"
  let c1 = @uscc.compute_check_char(body1).unwrap()
  let parsed1 = @uscc.parse(body1 + c1.to_string()).unwrap()
  assert_eq(parsed1.authority_name, "民政")
  assert_eq(parsed1.category_name, "社会团体")
  let body2 = "12310000425001236"
  let c2 = @uscc.compute_check_char(body2).unwrap()
  let parsed2 = @uscc.parse(body2 + c2.to_string()).unwrap()
  assert_eq(parsed2.authority_name, "机构编制")
  assert_eq(parsed2.category_name, "事业单位")
  assert_eq(parsed2.province_name, "上海市")
  // National-level 100000 authority (ICBC public record) & MCA 54/55 village/community committees
  let national = @uscc.parse("91100000100003962T").unwrap()
  assert_eq(national.area_code, "100000")
  assert_eq(national.province_name, "国家级登记机关")
  assert_eq(@uscc.category_name('5', '4'), Some("村民委员会"))
  assert_eq(@uscc.category_name('5', '5'), Some("居民委员会"))
  // Reject USCC whose outer MOD-31 passes but embedded GB 11714 org code fails
  assert_eq(
    @uscc.parse("91440300708461137X"),
    Err(@uscc.InvalidOrgCode("708461137")),
  )
}

///|
test "mask USCC preserves first 4 and last 4 chars" {
  assert_eq(@uscc.mask("91440300708461136t"), "9144**********136T")
}

///|
test "single-character perturbation always fails MOD-31 checksum" {
  let valid = "91350100M000100Y43"
  let chars = valid.iter().collect()
  for pos = 8; pos < 17; pos = pos + 1 {
    let orig = chars[pos]
    let flipped = if orig == '0' { '1' } else { '0' }
    chars[pos] = flipped
    assert_false(@uscc.is_valid(String::from_array(chars)))
    chars[pos] = orig
  }
}
