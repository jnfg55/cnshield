///|
test "facade integrates validation, scanning, redaction, and restoration" {
  assert_true(@cnshield.is_valid_id("11010519491231002X"))
  assert_true(@cnshield.is_valid_uscc("91440300708461136T"))
  let upgraded = @cnshield.upgrade_id_15_to_18("110105491231002").unwrap()
  assert_eq(upgraded.normalized, "11010519491231002X")
  assert_eq(@cnshield.rmb_to_upper(50000L), "伍佰元整")
  assert_eq(@cnshield.upper_to_cents("伍佰元整"), Ok(50000L))
  let one_shot = @cnshield.redact_once(
    "客户手机13812345678，身份证11010519491231002X",
  )
  assert_eq(
    one_shot.redacted_text,
    "客户手机138****5678，身份证110105********002X",
  )
  let v = @cnshield.new_vault()
  let r = v.redact(
    "合同方税号91440300708461136T，对接邮箱ops@company.cn",
  )
  assert_eq(r.replaced_count, 2)
  assert_eq(
    v.restore(r.redacted_text).restored_text,
    "合同方税号91440300708461136T，对接邮箱ops@company.cn",
  )
}

///|
test "exhaustive RMB round-trip across 200 structured amounts" {
  let bases : Array[Int64] = [
    0L, 1L, 7L, 10L, 19L, 100L, 105L, 110L, 1000L, 1005L, 1050L, 10000L, 10001L,
    10010L, 10100L, 100000L, 1000000L, 10000000L, 100000000L, 1000000000L,
  ]
  let fracs : Array[Int64] = [0L, 1L, 5L, 10L, 25L, 50L, 80L, 99L]
  for i = 0; i < bases.length(); i = i + 1 {
    for j = 0; j < fracs.length(); j = j + 1 {
      let amount = bases[i] * 100L + fracs[j]
      let upper = @cnshield.rmb_to_upper(amount)
      assert_eq(@cnshield.upper_to_cents(upper), Ok(amount))
      if amount > 0L {
        let neg = 0L - amount
        assert_eq(
          @cnshield.upper_to_cents(@cnshield.rmb_to_upper(neg)),
          Ok(neg),
        )
      }
    }
  }
}

///|
test "multi-turn AI agent workflow preserves token consistency across turns" {
  let vault = @cnshield.new_vault()
  let turn1 = vault.redact(
    "第1轮：员工11010519491231002X报销车牌京AD12345高速费",
  )
  let turn2 = vault.redact(
    "第2轮：补充同一员工11010519491231002X的手机号13900139000",
  )
  assert_true(turn1.redacted_text.contains("<CN_ID_1>"))
  assert_true(turn2.redacted_text.contains("<CN_ID_1>"))
  assert_true(turn2.redacted_text.contains("<CN_PHONE_1>"))
  assert_eq(vault.entry_count(), 3)
  // Export vault, reload in fresh instance, restore combined summary
  let saved = vault.export_json()
  let reloaded = @vault.RedactionVault::import_json(saved).unwrap()
  let final_reply = "审批通过：<CN_ID_1>（车牌 <CN_PLATE_1>）已短信通知 <CN_PHONE_1>。"
  let restored = reloaded.restore(final_reply)
  assert_eq(
    restored.restored_text,
    "审批通过：11010519491231002X（车牌 京AD12345）已短信通知 13900139000。",
  )
}

///|
test "v0.2.0 facade invoice validation, JSONL stream redaction, and PIPL risk gate" {
  let inv = @cnshield.parse_digital_invoice("26442000000123456789").unwrap()
  assert_eq(inv.year, 2026)
  assert_eq(inv.province_name, "广东省")
  assert_true(@cnshield.is_valid_digital_invoice("26442000000123456789"))
  let vat = @cnshield.parse_vat_invoice_code("044032300111").unwrap()
  assert_eq(vat.kind, @finance.ElectronicGeneral12)
  let jres = @cnshield.redact_jsonl_once(
    "{\"id\":\"11010519491231002X\",\"token\":\"tok_secret_123\"}\n{\"ok\":1}",
  )
  assert_eq(jres.processed_lines, 2)
  assert_eq(jres.error_lines.length(), 0)
  assert_false(jres.output.contains("11010519491231002X"))
  assert_false(jres.output.contains("tok_secret_123"))
  let risk = @cnshield.assess_text_risk(
    "请把 11010519491231002X 和 13812345678 发给外部模型",
  )
  assert_true(risk.should_block)
  assert_eq(risk.verdict, @vault.Critical)
}

///|
test "end-to-end 20-digit e-invoice auto-scan, reversible token restore, and masking" {
  let v = @cnshield.new_vault(mode=@vault.ReversibleToken)
  let r = v.redact(
    "请复核数电票 26442000000123456789 对应税号 91440300708461136T",
  )
  assert_true(r.redacted_text.contains("<CN_INVOICE_1>"))
  assert_true(r.redacted_text.contains("<CN_USCC_1>"))
  let back = v.restore(r.redacted_text)
  assert_eq(
    back.restored_text,
    "请复核数电票 26442000000123456789 对应税号 91440300708461136T",
  )
  let masked = @cnshield.redact_once("数电票26442000000123456789")
  assert_eq(masked.redacted_text, "数电票264420**********6789")
}
