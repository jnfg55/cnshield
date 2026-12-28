///|
test "reversible LLM prompt redaction and exact round-trip restoration" {
  let card_body = "622202100111234567"
  let card = card_body +
    @finance.compute_luhn_check_digit(card_body).unwrap().to_string()
  let prompt = "请核对客户身份证11010519491231002X与税号91440300708461136T，联系电话13812345678（再次确认13812345678），打款卡号" +
    card +
    "。"
  let vault = @vault.RedactionVault::new()
  let red = vault.redact(prompt)
  assert_eq(red.replaced_count, 5)
  // Repeated phone number gets the same placeholder (<CN_PHONE_1>)
  assert_eq(vault.entry_count(), 4)
  assert_false(red.redacted_text.contains("11010519491231002X"))
  assert_false(red.redacted_text.contains("91440300708461136T"))
  assert_false(red.redacted_text.contains("13812345678"))
  assert_false(red.redacted_text.contains(card))
  assert_true(red.redacted_text.contains("<CN_ID_1>"))
  assert_true(red.redacted_text.contains("<CN_USCC_1>"))
  assert_true(red.redacted_text.contains("<CN_PHONE_1>"))
  assert_true(red.redacted_text.contains("<BANK_CARD_1>"))
  // Exact restoration of redacted prompt recovers original byte-for-byte
  let restored_prompt = vault.restore(red.redacted_text)
  assert_eq(restored_prompt.restored_text, prompt)
  assert_eq(restored_prompt.restored_count, 5)
  assert_eq(restored_prompt.unknown_tokens.length(), 0)
  // Simulated LLM reply with one hallucinated token <CN_ID_99>
  let llm_reply = "已通过审核：<CN_ID_1> 税号 <CN_USCC_1>，请联系 <CN_PHONE_1>，异常占位符 <CN_ID_99>。"
  let restored_reply = vault.restore(llm_reply)
  assert_eq(restored_reply.restored_count, 3)
  assert_eq(restored_reply.unknown_tokens, ["<CN_ID_99>"])
  assert_true(restored_reply.restored_text.contains("11010519491231002X"))
  assert_true(restored_reply.restored_text.contains("<CN_ID_99>"))
}

///|
test "partial mask, category tag, and deterministic hash pseudonym modes" {
  let text = "ID=11010519491231002X TEL=13812345678 MAIL=alice@example.cn IP=10.20.30.40"
  // PartialMask
  let v_mask = @vault.RedactionVault::new(mode=@vault.PartialMask)
  let r_mask = v_mask.redact(text)
  assert_eq(
    r_mask.redacted_text,
    "ID=110105********002X TEL=138****5678 MAIL=a***@example.cn IP=10.20.*.*",
  )
  // CategoryTag
  let v_tag = @vault.RedactionVault::new(mode=@vault.CategoryTag)
  let r_tag = v_tag.redact(text)
  assert_eq(
    r_tag.redacted_text,
    "ID=[REDACTED:CN_ID] TEL=[REDACTED:CN_PHONE] MAIL=[REDACTED:EMAIL] IP=[REDACTED:IPV4]",
  )
  // HashPseudonym is deterministic with the same salt and distinct across salts
  let v_h1 = @vault.RedactionVault::new(mode=@vault.HashPseudonym("salt-a"))
  let v_h2 = @vault.RedactionVault::new(mode=@vault.HashPseudonym("salt-a"))
  let v_h3 = @vault.RedactionVault::new(mode=@vault.HashPseudonym("salt-b"))
  let out1 = v_h1.redact("11010519491231002X").redacted_text
  let out2 = v_h2.redact("11010519491231002X").redacted_text
  let out3 = v_h3.redact("11010519491231002X").redacted_text
  assert_eq(out1, out2)
  assert_not_eq(out1, out3)
  assert_true(out1.has_prefix("<CN_ID#"))
}

///|
test "vault export_json and import_json round-trip across sessions" {
  let v1 = @vault.RedactionVault::new()
  let red = v1.redact("联系13812345678，身份证11010519491231002X")
  let serialized = v1.export_json()
  let v2 = @vault.RedactionVault::import_json(serialized).unwrap()
  assert_eq(v2.entry_count(), 2)
  let restored = v2.restore(red.redacted_text)
  assert_eq(
    restored.restored_text,
    "联系13812345678，身份证11010519491231002X",
  )
  assert_true(@vault.RedactionVault::import_json("not json") is Err(_))
}

///|
test "structured JSON redaction protects both PII values and sensitive keys" {
  let payload =
    #|{"user":{"name":"张三","id":"11010519491231002X","mobile":"13812345678"},"auth":{"db_password":"SuperSecret!2026","api_key":"custom-internal-secret"},"ok":true}
  let vault = @vault.RedactionVault::new()
  let cleaned = vault.redact_json(payload).unwrap()
  // Output must remain valid JSON
  assert_true(@json.valid(cleaned))
  assert_false(cleaned.contains("11010519491231002X"))
  assert_false(cleaned.contains("13812345678"))
  assert_false(cleaned.contains("SuperSecret!2026"))
  assert_false(cleaned.contains("custom-internal-secret"))
  // Non-sensitive fields stay intact
  assert_true(cleaned.contains("张三"))
  // Vault can restore the JSON payload cleanly
  let restored = vault.restore(cleaned)
  assert_true(restored.restored_text.contains("SuperSecret!2026"))
  assert_true(restored.restored_text.contains("11010519491231002X"))
}

///|
test "zero-leak audit reports never expose raw secrets" {
  let secret_id = "11010519491231002X"
  let secret_key = "sk-proj-abc1234567890XYZ98765432"
  let vault = @vault.RedactionVault::new()
  let _ = vault.redact("ID=" + secret_id + " KEY=" + secret_key)
  let summary = vault.audit_summary()
  assert_eq(summary.total_findings, 2)
  assert_eq(summary.critical_count, 2)
  assert_eq(summary.verified_count, 2)
  let md = vault.audit_markdown()
  assert_false(md.contains(secret_id))
  assert_false(md.contains(secret_key))
  assert_true(md.contains("110105********002X"))
  let j = vault.audit_json()
  assert_true(@json.valid(j))
  assert_false(j.contains(secret_id))
  assert_false(j.contains(secret_key))
}

///|
test "multi-turn chat transcript batch redaction and hallucination-checked restore" {
  let vault = @vault.RedactionVault::new(mode=@vault.ReversibleToken)
  let msgs : Array[@vault.ChatMessage] = [
    { role: "system", content: "你是财务合规助手。", },
    {
      role: "user",
      content: "核对员工 11010519491231002X 与手机 13812345678 的报销单。",
    },
    {
      role: "user",
      content: "补充：同一员工 11010519491231002X 的公司税号是 91440300708461136T。",
    },
  ]
  let red = vault.redact_messages(msgs)
  assert_eq(red.touched_messages, 2)
  assert_eq(red.total_replacements, 4)
  assert_eq(red.messages[0].content, "你是财务合规助手。")
  assert_true(red.messages[1].content.contains("<CN_ID_1>"))
  assert_true(red.messages[2].content.contains("<CN_ID_1>"))
  assert_true(red.messages[2].content.contains("<CN_USCC_1>"))
  let llm_transcript : Array[@vault.ChatMessage] = [
    {
      role: "assistant",
      content: "已确认 <CN_ID_1>（税号 <CN_USCC_1>），通知 <CN_PHONE_1>；异常 <CN_ID_77>。",
    },
  ]
  let rest = vault.restore_messages(llm_transcript)
  assert_eq(rest.restored_count, 3)
  assert_eq(rest.unknown_tokens, ["<CN_ID_77>"])
  assert_true(rest.messages[0].content.contains("11010519491231002X"))
  assert_true(rest.messages[0].content.contains("91440300708461136T"))
  assert_true(rest.messages[0].content.contains("13812345678"))
}

///|
test "JSONL stream redactor quarantines bad lines in strict mode and supports lenient fallback" {
  let vault = @vault.RedactionVault::new(mode=@vault.PartialMask)
  let stream = "{\"user\":\"11010519491231002X\",\"api_key\":\"live-secret-999\"}\n" +
    "\n" +
    "{\"phone\":\"13812345678\",\"ok\":true}\n" +
    "not-json phone=13900139000"
  let strict_res = vault.redact_jsonl(stream)
  assert_eq(strict_res.processed_lines, 2)
  assert_eq(strict_res.empty_lines, 1)
  assert_eq(strict_res.error_lines, [4])
  assert_false(strict_res.output.contains("11010519491231002X"))
  assert_false(strict_res.output.contains("live-secret-999"))
  assert_false(strict_res.output.contains("13812345678"))
  assert_false(strict_res.output.contains("not-json"))
  assert_false(strict_res.output.contains("13900139000"))
  assert_true(strict_res.output.contains("malformed_jsonl_line_quarantined"))
  let lenient_res = vault.redact_jsonl(stream, strict=false)
  assert_eq(lenient_res.error_lines, [4])
  assert_false(lenient_res.output.contains("13900139000"))
  assert_true(lenient_res.output.contains("139****9000"))
}

///|
test "JSON escaped quote round-trip, literal placeholder isolation, custom tag, sensitive containers, zero key leak" {
  // JSON restore preserves escaped quotes cleanly
  let v1 = @vault.RedactionVault::new()
  let raw_json = "{\"token\":\"样例\\\"甲\"}"
  let red_json = v1.redact_json(raw_json, indent=0).unwrap()
  let rest_json = v1.restore(red_json)
  assert_eq(rest_json.restored_text, raw_json)
  assert_true(@json.valid(rest_json.restored_text))
  // Literal placeholder collision protection
  let v2 = @vault.RedactionVault::new()
  let lit_text = "格式示例 <EMAIL_1>，测试邮箱 qa@example.org"
  assert_eq(
    v2.restore(v2.redact(lit_text).redacted_text).restored_text,
    lit_text,
  )
  // Custom lowercase tag round-trip
  let pol : @scanner.ScanPolicy = {
    ..@scanner.ScanPolicy::default(),
    custom_rules: [
      { tag: "order", prefix: "ORD-", min_body_len: 3, max_body_len: 6, },
    ],
  }
  let v3 = @vault.RedactionVault::new(policy=pol)
  assert_eq(
    v3.restore(v3.redact("订单 ORD-123").redacted_text).restored_text,
    "订单 ORD-123",
  )
  // Symmetric case-insensitive sensitive keys + numeric/container values + zero dynamic key leak
  let v4 = @vault.RedactionVault::new(mode=@vault.CategoryTag)
  let c1 = v4
    .redact_json("{\"note\":\"示例\",\"token_count\":5}", sensitive_keys=[
      "NOTE",
    ])
    .unwrap()
  assert_false(c1.contains("示例"))
  assert_true(c1.contains("5"))
  let c2 = v4
    .redact_json("{\"note\":123,\"note_arr\":[\"样例甲\"]}", sensitive_keys=[
      "note",
    ])
    .unwrap()
  assert_false(c2.contains("123"))
  assert_false(c2.contains("样例甲"))
  let v5 = @vault.RedactionVault::new(mode=@vault.CategoryTag)
  let _ = v5
    .redact_json("{\"note_样例甲\":\"乙\"}", sensitive_keys=["note"])
    .unwrap()
  assert_false(v5.audit_json().contains("样例甲"))
  assert_false(v5.audit_markdown().contains("样例甲"))
}

///|
test "PIPL compliance risk assessment and block threshold gating" {
  let clean_vault = @vault.RedactionVault::new()
  let _ = clean_vault.redact("普通合规业务文本，无敏感字段。")
  let clean_risk = clean_vault.assess_risk()
  assert_eq(clean_risk.score, 0)
  assert_eq(clean_risk.verdict, @vault.Clean)
  assert_false(clean_risk.should_block)

  let medium_vault = @vault.RedactionVault::new()
  let _ = medium_vault.redact("联系邮箱 ops@example.cn")
  let med_default = medium_vault.assess_risk(block_at=@scanner.Critical)
  assert_eq(med_default.score, 8)
  assert_eq(med_default.verdict, @vault.Low)
  assert_false(med_default.should_block)
  assert_true(medium_vault.assess_risk(block_at=@scanner.Medium).should_block)

  let crit_vault = @vault.RedactionVault::new()
  let _ = crit_vault.redact(
    "身份证11010519491231002X 手机13812345678 税号91440300708461136T",
  )
  let crit = crit_vault.assess_risk(block_at=@scanner.Critical)
  assert_eq(crit.verdict, @vault.Critical)
  assert_true(crit.score >= 70)
  assert_true(crit.should_block)
}
