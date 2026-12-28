///|
test "bench: GB 11643 ID + GB 32100 USCC + 20-digit invoice validation" (
  b : @bench.T,
) {
  b.bench(name="validators_bundle", fn() {
    b.keep(@cnshield.is_valid_id("11010519491231002X"))
    b.keep(@cnshield.is_valid_uscc("91440300708461136T"))
    b.keep(@cnshield.is_valid_digital_invoice("26442000000123456789"))
  })
}

///|
test "bench: RMB uppercase round-trip" (b : @bench.T) {
  b.bench(name="rmb_roundtrip", fn() {
    let upper = @cnshield.rmb_to_upper(123456789L)
    b.keep(@cnshield.upper_to_cents(upper))
  })
}

///|
test "bench: scanner all 11 built-in categories mixed Chinese enterprise prompt" (
  b : @bench.T,
) {
  let prompt = "报销审批单：员工身份证11010519491231002X，企业税号91440300708461136T，" +
    "打款卡3782 822463 10005，数电票2444 2000 0001 2345 6789，手机138 1234 5678，" +
    "座机021-58881234，车牌豫AE12345，邮箱ops@example.cn，内网10.16.8.24，" +
    "令牌eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig12345678，密钥sk-proj-demo1234567890ABCDEF9876。"
  b.bench(name="scan_enterprise_prompt", fn() { b.keep(@cnshield.scan(prompt)) })
}

///|
test "bench: reversible vault redact + restore cycle" (b : @bench.T) {
  let prompt = "请核对客户11010519491231002X的数电票26442000000123456789，手机13812345678，税号91440300708461136T。"
  b.bench(name="vault_redact_restore", fn() {
    let v = @cnshield.new_vault(mode=@vault.ReversibleToken)
    let r = v.redact(prompt)
    b.keep(v.restore(r.redacted_text))
  })
}

///|
test "bench: structured JSONL stream redaction" (b : @bench.T) {
  let stream = "{\"id\":\"11010519491231002X\",\"token\":\"secret_tok_999\"}\n" +
    "{\"invoice\":\"26442000000123456789\",\"phone\":\"13812345678\"}\n" +
    "{\"uscc\":\"91440300708461136T\",\"email\":\"audit@company.cn\"}"
  b.bench(name="jsonl_stream_redact", fn() {
    b.keep(@cnshield.redact_jsonl_once(stream))
  })
}
