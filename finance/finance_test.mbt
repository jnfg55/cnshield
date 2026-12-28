///|
test "bank card Luhn checksum, network detection, and masking" {
  // UnionPay 19-digit card constructed with exact Luhn check digit
  let up_payload = "622202100111234567"
  let up_chk = @finance.compute_luhn_check_digit(up_payload).unwrap()
  let up_card = up_payload + up_chk.to_string()
  let parsed = @finance.parse_bank_card(up_card).unwrap()
  assert_eq(parsed.network, @finance.UnionPay)
  assert_eq(parsed.bin, "622202")
  assert_eq(parsed.normalized, up_card)
  assert_true(
    @finance.is_valid_bank_card("6222 0210 0111 2345 67" + up_chk.to_string()),
  )
  // Visa 16-digit
  let visa_body = "411111111111111"
  let visa = visa_body +
    @finance.compute_luhn_check_digit(visa_body).unwrap().to_string()
  assert_eq(@finance.parse_bank_card(visa).unwrap().network, @finance.Visa)
  // Mastercard 2221-2720 range
  let mc_body = "222100000000000"
  let mc = mc_body +
    @finance.compute_luhn_check_digit(mc_body).unwrap().to_string()
  assert_eq(@finance.parse_bank_card(mc).unwrap().network, @finance.Mastercard)
  // Amex 15-digit
  let amex_body = "37828224631000"
  let amex = amex_body +
    @finance.compute_luhn_check_digit(amex_body).unwrap().to_string()
  assert_eq(@finance.parse_bank_card(amex).unwrap().network, @finance.Amex)
  // Corrupt last digit must fail Luhn
  assert_eq(
    @finance.parse_bank_card("4111111111111112"),
    Err(@finance.LuhnCheckFailed),
  )
  assert_eq(@finance.parse_bank_card("12345"), Err(@finance.InvalidLength(5)))
  assert_eq(@finance.mask_bank_card(visa), "4111********1111")
}

///|
test "RMB uppercase formatting obeys PBOC accounting rules" {
  assert_eq(@finance.rmb_to_upper(0L), "零元整")
  assert_eq(@finance.rmb_to_upper(5L), "伍分")
  assert_eq(@finance.rmb_to_upper(50L), "伍角整")
  assert_eq(@finance.rmb_to_upper(56L), "伍角陆分")
  assert_eq(@finance.rmb_to_upper(100L), "壹元整")
  assert_eq(@finance.rmb_to_upper(1000L), "壹拾元整")
  assert_eq(@finance.rmb_to_upper(10005L), "壹佰元零伍分")
  assert_eq(@finance.rmb_to_upper(10100L), "壹佰零壹元整")
  assert_eq(@finance.rmb_to_upper(100500L), "壹仟零伍元整")
  assert_eq(
    @finance.rmb_to_upper(1234567L),
    "壹万贰仟叁佰肆拾伍元陆角柒分",
  )
  assert_eq(@finance.rmb_to_upper(1005000L), "壹万零伍拾元整")
  assert_eq(@finance.rmb_to_upper(10000000L), "壹拾万元整")
  assert_eq(@finance.rmb_to_upper(10100000L), "壹拾万壹仟元整")
  assert_eq(@finance.rmb_to_upper(10010000L), "壹拾万零壹佰元整")
  assert_eq(@finance.rmb_to_upper(10000000100L), "壹亿零壹元整")
  assert_eq(@finance.rmb_to_upper(10000100000L), "壹亿零壹仟元整")
  assert_eq(@finance.rmb_to_upper(10100000000L), "壹亿零壹佰万元整")
  assert_eq(@finance.rmb_to_upper(-5000L), "负伍拾元整")
}

///|
test "RMB uppercase bidirectional round-trip across edge cases" {
  let samples : Array[Int64] = [
    0L, 1L, 9L, 10L, 11L, 99L, 100L, 101L, 109L, 110L, 1000L, 1001L, 1005L, 1010L,
    10000L, 10005L, 10050L, 10100L, 10500L, 100000L, 100005L, 100050L, 100500L, 105000L,
    1234567L, 10000000L, 10000005L, 10010000L, 10100000L, 100000000L, 100000001L,
    10000000000L, 10000000100L, 10000100000L, 10100000000L, 98765432109876L, -1L,
    -10005L, -12345678901L,
  ]
  for i = 0; i < samples.length(); i = i + 1 {
    let v = samples[i]
    let text = @finance.rmb_to_upper(v)
    assert_eq(@finance.upper_to_cents(text), Ok(v))
  }
  // Also accept optional 人民币 prefix, 圆, 正, and bare 拾
  assert_eq(@finance.upper_to_cents("人民币拾圆正"), Ok(1000L))
  assert_eq(
    @finance.upper_to_cents("人民币壹佰贰拾叁圆肆角伍分"),
    Ok(12345L),
  )
  assert_eq(@finance.upper_to_cents(""), Err(@finance.EmptyInput))
  assert_true(@finance.upper_to_cents("非法金额") is Err(_))
}

///|
test "China mobile, landline, and license plate validators" {
  let m1 = @finance.parse_cn_mobile("13812345678").unwrap()
  assert_eq(m1.carrier, @finance.ChinaMobile)
  assert_eq(@finance.mask_cn_mobile("+86 138-1234-5678"), "138****5678")
  assert_eq(
    @finance.parse_cn_mobile("18612345678").unwrap().carrier,
    @finance.ChinaUnicom,
  )
  assert_eq(
    @finance.parse_cn_mobile("18912345678").unwrap().carrier,
    @finance.ChinaTelecom,
  )
  assert_eq(
    @finance.parse_cn_mobile("19212345678").unwrap().carrier,
    @finance.ChinaBroadnet,
  )
  assert_false(@finance.is_valid_cn_mobile("12812345678"))
  assert_false(@finance.is_valid_cn_mobile("1381234567"))
  // Landlines
  assert_true(@finance.is_valid_cn_landline("010-88886666"))
  assert_true(@finance.is_valid_cn_landline("0755-26661234"))
  assert_true(@finance.is_valid_cn_landline("0571-8888888"))
  assert_false(@finance.is_valid_cn_landline("010-08886666"))
  assert_false(@finance.is_valid_cn_landline("110-88886666"))
  // License plates: fuel & NEV
  let p_fuel = @finance.parse_cn_license_plate("粤B·12345").unwrap()
  assert_eq(p_fuel.normalized, "粤B12345")
  assert_eq(p_fuel.kind, @finance.StandardFuel)
  let p_nev_small = @finance.parse_cn_license_plate("京AD12345").unwrap()
  assert_eq(p_nev_small.kind, @finance.NewEnergySmall)
  let p_nev_large = @finance.parse_cn_license_plate("沪A12345F").unwrap()
  assert_eq(p_nev_large.kind, @finance.NewEnergyLarge)
  // Letters I and O are prohibited on Chinese plates; >2 letters in 5-char serial rejected
  assert_false(@finance.is_valid_cn_license_plate("京AI1234"))
  assert_false(@finance.is_valid_cn_license_plate("京AO1234"))
  assert_false(@finance.is_valid_cn_license_plate("美A12345"))
  assert_false(@finance.is_valid_cn_license_plate("京ABCDEF"))
  // MPS expanded NEV series (e.g., Zhengzhou 豫AE)
  assert_true(@finance.is_valid_cn_license_plate("豫AE12345"))
  // Leading '+' requires full +86 country code; all-zero card rejected by business parser
  assert_false(@finance.is_valid_cn_mobile("+13812345678"))
  assert_false(@finance.is_valid_bank_card("0000000000000000"))
}

///|
test "RMB Int64 min_value round-trip and malformed unit order rejection" {
  let min_v = -9223372036854775807L - 1L
  assert_eq(@finance.upper_to_cents(@finance.rmb_to_upper(min_v)), Ok(min_v))
  assert_true(@finance.upper_to_cents("壹佰贰佰元整") is Err(_))
  assert_true(@finance.upper_to_cents("壹万贰万元整") is Err(_))
  assert_true(@finance.upper_to_cents("壹拾贰佰元整") is Err(_))
  assert_true(@finance.upper_to_cents("元伍分") is Err(_))
  assert_true(@finance.upper_to_cents("壹元贰分零") is Err(_))
}

///|
test "20-digit digitalized e-invoice (数电票) parser, validator, and masker" {
  let inv = @finance.parse_digital_invoice("2444 2000 0001 2345 6789").unwrap()
  assert_eq(inv.normalized, "24442000000123456789")
  assert_eq(inv.year, 2024)
  assert_eq(inv.province_code, "44")
  assert_eq(inv.province_name, "广东省")
  assert_eq(inv.channel, @finance.ElectronicPlatform)
  // Per STA Announcement No. 11 (2024) Art. 4: digits 6..20 (15 digits) are sequence
  assert_eq(inv.sequence, "000000123456789")
  assert_eq(@finance.mask_invoice_no(inv.normalized), "244420**********6789")
  // Leading 1 in 15-digit sequence is non-zero (must not report ZeroSequence)
  let non_zero = @finance.parse_digital_invoice("24442100000000000000").unwrap()
  assert_eq(non_zero.sequence, "100000000000000")
  // Transport e-ticket & paper digital channels
  let rail = @finance.parse_digital_invoice("26119000000000088888").unwrap()
  assert_eq(rail.year, 2026)
  assert_eq(rail.province_name, "北京市")
  assert_eq(rail.channel, @finance.TransportEticket)
  let paper = @finance.parse_digital_invoice("25317000000000012345").unwrap()
  assert_eq(paper.province_name, "上海市")
  assert_eq(paper.channel, @finance.TaxAuthorityIssued)
  // Reject invalid year, province, channel, zero sequence, and length
  assert_eq(
    @finance.parse_digital_invoice("19112000000123456789"),
    Err(@finance.InvalidYear(2019)),
  )
  assert_eq(
    @finance.parse_digital_invoice("24992000000123456789"),
    Err(@finance.InvalidProvinceCode("99")),
  )
  assert_eq(
    @finance.parse_digital_invoice("24115000000123456789"),
    Err(@finance.InvalidChannel('5')),
  )
  assert_eq(
    @finance.parse_digital_invoice("24112000000000000000"),
    Err(@finance.ZeroSequence),
  )
  assert_false(@finance.is_valid_digital_invoice("241120000001234"))
}

///|
test "legacy 10-digit and 12-digit VAT invoice codes and 8-digit serials" {
  let e_gen = @finance.parse_vat_invoice_code("044032300111").unwrap()
  assert_eq(e_gen.length, 12)
  assert_eq(e_gen.province_code, "44")
  assert_eq(e_gen.province_name, "广东省")
  assert_eq(e_gen.year, 2023)
  assert_eq(e_gen.kind, @finance.ElectronicGeneral12)
  assert_eq(@finance.mask_invoice_no("044032300111"), "0440******11")
  // STA official suffixes: 11=电子普票, 12=通行费电子普票, 13=电子专票, 04/05=纸质普票
  let toll = @finance.parse_vat_invoice_code("011002200112").unwrap()
  assert_eq(toll.province_name, "北京市")
  assert_eq(toll.kind, @finance.ElectronicToll12)
  let e_spec = @finance.parse_vat_invoice_code("031002100113").unwrap()
  assert_eq(e_spec.kind, @finance.ElectronicSpecial12)
  let paper = @finance.parse_vat_invoice_code("044032300104").unwrap()
  assert_eq(paper.kind, @finance.PaperGeneral12)
  assert_eq(
    @finance.parse_vat_invoice_code("044032300199"),
    Err(@finance.InvalidVatKind("99")),
  )
  // 10-digit legacy codes including 1995 edition (国税函发〔1995〕18 号)
  let spec95 = @finance.parse_vat_invoice_code("1301951141").unwrap()
  assert_eq(spec95.year, 1995)
  assert_eq(spec95.province_name, "河北省")
  let spec10 = @finance.parse_vat_invoice_code("1100214130").unwrap()
  assert_eq(spec10.length, 10)
  assert_eq(spec10.province_code, "11")
  assert_eq(spec10.province_name, "北京市")
  assert_eq(spec10.year, 2021)
  assert_eq(spec10.kind, @finance.LegacySpecial10)
  assert_eq(@finance.mask_invoice_no("1100214130"), "1100****30")
  // Reject bad prefix / province / length
  assert_eq(
    @finance.parse_vat_invoice_code("144032300111"),
    Err(@finance.InvalidPrefix('1')),
  )
  assert_eq(
    @finance.parse_vat_invoice_code("099032300111"),
    Err(@finance.InvalidProvinceCode("99")),
  )
  // 8-digit serials
  assert_true(@finance.is_valid_vat_invoice_no("12345678"))
  assert_false(@finance.is_valid_vat_invoice_no("00000000"))
  assert_false(@finance.is_valid_vat_invoice_no("1234567"))
}
