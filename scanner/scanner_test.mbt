///|
test "scan detects multi-category Chinese PII and technical secrets cleanly" {
  let card_body = "622202100111234567"
  let card = card_body +
    @finance.compute_luhn_check_digit(card_body).unwrap().to_string()
  let text = "联系人：张三，身份证11010519491231002X，税号91440300708461136T，手机13812345678，座机010-88886666，车牌京AD12345，卡号" +
    card +
    "，邮箱alice.chen@example.cn，服务器192.168.10.42，密钥sk-proj-abc1234567890XYZ98765432。"
  let findings = @scanner.scan(text)
  assert_eq(findings.length(), 9)
  assert_eq(findings[0].kind, @scanner.CnResidentId)
  assert_eq(findings[0].value, "11010519491231002X")
  assert_eq(findings[0].confidence, @scanner.Verified)
  assert_eq(findings[1].kind, @scanner.CnUscc)
  assert_eq(findings[1].value, "91440300708461136T")
  assert_eq(findings[2].kind, @scanner.CnMobile)
  assert_eq(findings[2].value, "13812345678")
  assert_eq(findings[3].kind, @scanner.CnLandline)
  assert_eq(findings[3].value, "010-88886666")
  assert_eq(findings[4].kind, @scanner.CnLicensePlate)
  assert_eq(findings[4].value, "京AD12345")
  assert_eq(findings[5].kind, @scanner.BankCard)
  assert_eq(findings[5].value, card)
  assert_eq(findings[6].kind, @scanner.Email)
  assert_eq(findings[6].value, "alice.chen@example.cn")
  assert_eq(findings[7].kind, @scanner.Ipv4)
  assert_eq(findings[7].value, "192.168.10.42")
  assert_eq(findings[8].kind, @scanner.ApiSecret)
  assert_eq(findings[8].value, "sk-proj-abc1234567890XYZ98765432")
}

///|
test "checksum verification prevents false positives on fake IDs, USCCs, and cards" {
  // Invalid ID checksum (9 instead of X), invalid USCC checksum (0 instead of T),
  // invalid bank card Luhn, all-zero 16-digit run, mobile buried inside 20-digit order ID,
  // version string 1.2.3.4.5, invalid IPv4 999.1.1.1
  let text = "伪造ID 110105194912310029，伪造税号 914403007084611360，伪造卡 4111111111111112，零串 0000000000000000，长订单号 99991381234567800000，版本 1.2.3.4.5，坏IP 999.1.1.1。"
  let findings = @scanner.scan(text)
  assert_eq(findings.length(), 0)
}

///|
test "scan tracks accurate multiline line and column offsets" {
  let text = "line1 ok\nID:11010519491231002X\nPhone:+86 186-1234-5678"
  let findings = @scanner.scan(text)
  assert_eq(findings.length(), 2)
  assert_eq(findings[0].line, 2)
  assert_eq(findings[0].column, 4)
  assert_eq(findings[1].line, 3)
  assert_eq(findings[1].column, 7)
  assert_eq(findings[1].value, "+86 186-1234-5678")
}

///|
test "scan detects JWT, AWS/Alibaba/GitHub tokens, allowlist, and custom rules" {
  let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
  let text = "jwt=" +
    jwt +
    " aws=AKIAIOSFODNN7EXAMPLE ali=LTAI5t8AbCdEfGhIjKlMnOpQ gh=ghp_1234567890abcdefghij1234567890 ip=127.0.0.1 ord=ORD-20261227"
  let policy : @scanner.ScanPolicy = {
    ..@scanner.ScanPolicy::default(),
    allowlist: ["127.0.0.1"],
    custom_rules: [
      { tag: "ORDER_ID", prefix: "ORD-", min_body_len: 6, max_body_len: 16, },
    ],
  }
  let findings = @scanner.scan_with_policy(text, policy)
  assert_eq(findings.length(), 5)
  assert_eq(findings[0].kind, @scanner.JwtToken)
  assert_eq(findings[1].kind, @scanner.ApiSecret)
  assert_eq(findings[1].value, "AKIAIOSFODNN7EXAMPLE")
  assert_eq(findings[2].kind, @scanner.ApiSecret)
  assert_eq(findings[2].value, "LTAI5t8AbCdEfGhIjKlMnOpQ")
  assert_eq(findings[3].kind, @scanner.ApiSecret)
  assert_eq(findings[3].value, "ghp_1234567890abcdefghij1234567890")
  assert_eq(findings[4].kind, @scanner.Custom("ORDER_ID"))
  assert_eq(findings[4].value, "ORD-20261227")
}

///|
test "grouped bank card with spaces is detected cleanly" {
  let payload = "411111111111111"
  let chk = @finance.compute_luhn_check_digit(payload).unwrap().to_string()
  let text = "Card: 4111 1111 1111 111" + chk + " end."
  let findings = @scanner.scan(text)
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].kind, @scanner.BankCard)
  assert_eq(findings[0].value, "4111 1111 1111 111" + chk)
}

///|
test "license plate scan does not consume surrounding whitespace" {
  let text = "车牌 粤B·12345 停在入口，新能源 沪A·D12345 紧随其后"
  let findings = @scanner.scan(text)
  assert_eq(findings.length(), 2)
  assert_eq(findings[0].kind, @scanner.CnLicensePlate)
  assert_eq(findings[0].value, "粤B·12345")
  assert_eq(findings[1].kind, @scanner.CnLicensePlate)
  assert_eq(findings[1].value, "沪A·D12345")
}

///|
test "scanner detects 20-digit China digitalized e-invoice (plain & grouped) as Heuristic" {
  let text = "报销数电票号 26442000000123456789 与分组 2444 2000 0001 2345 6789 已归档，普通流水号 19995000000123456789 不应误报"
  let findings = @scanner.scan(text)
  assert_eq(findings.length(), 2)
  assert_eq(findings[0].kind, @scanner.CnDigitalInvoice)
  assert_eq(findings[0].value, "26442000000123456789")
  assert_eq(findings[0].confidence, @scanner.Heuristic)
  assert_eq(findings[1].kind, @scanner.CnDigitalInvoice)
  assert_eq(findings[1].value, "2444 2000 0001 2345 6789")
}

///|
test "scanner parity: grouped mobile/86 prefix, Amex 4-6-5, IPv4 period, email dots/underscore, overlap risk" {
  assert_eq(@scanner.scan("138 1234 5678").length(), 1)
  assert_true(
    @scanner.scan("8613812345678").any(fn(f) { f.kind == @scanner.CnMobile }),
  )
  assert_true(
    @scanner.scan("3782 822463 10005").any(fn(f) { f.kind == @scanner.BankCard }),
  )
  assert_eq(@scanner.scan("IP 192.0.2.1.").length(), 1)
  assert_eq(@scanner.scan("a..b@example.org").length(), 0)
  assert_eq(@scanner.scan("_qa@example.org").length(), 1)
  // Overlap risk preservation: Visa card inside email local-part keeps Critical risk
  let overlap = @scanner.scan("4111111111111111@example.org")
  assert_eq(overlap.length(), 1)
  assert_eq(overlap[0].kind, @scanner.Email)
  assert_eq(overlap[0].risk, @scanner.Critical)
}
