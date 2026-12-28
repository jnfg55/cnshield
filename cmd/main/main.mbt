///|
fn print_banner(title : String) -> Unit {
  println(
    "====================================================================",
  )
  println("  " + title)
  println(
    "====================================================================",
  )
}

///|
fn main {
  print_banner("CNShield v0.2.0 - Pure-MoonBit Compliance & LLM Privacy Vault")
  println("")

  // ------------------------------------------------------------------
  // Demo 1: Chinese National Standards & Financial Verification
  // ------------------------------------------------------------------
  print_banner(
    "1. National Standards Validation (GB 11643 / GB 32100 / ISO 7812 / RMB)",
  )
  match @cnshield.parse_id("11010519491231002X") {
    Ok(id) => {
      let g = match id.gender {
        @cnid.Male => "Male (男)"
        @cnid.Female => "Female (女)"
      }
      println(
        "[GB 11643-1999] Valid ID: " +
        @cnid.mask(id.normalized) +
        " | Region: " +
        id.province_name +
        " (" +
        id.area_code +
        ") | Born: " +
        id.birth_year.to_string() +
        "-" +
        id.birth_month.to_string() +
        "-" +
        id.birth_day.to_string() +
        " | Gender: " +
        g,
      )
    }
    Err(_) => println("[GB 11643-1999] Unexpected error")
  }
  match @cnshield.parse_uscc("91440300708461136T") {
    Ok(u) =>
      println(
        "[GB 32100-2015] Valid USCC: " +
        @uscc.mask(u.normalized) +
        " | Authority: " +
        u.authority_name +
        " | Category: " +
        u.category_name +
        " | Region: " +
        u.province_name +
        " | OrgCode valid: " +
        @uscc.is_valid_org_code(u.org_code).to_string(),
      )
    Err(_) => println("[GB 32100-2015] Unexpected error")
  }
  let card_payload = "622202100111234567"
  let card_chk = @finance.compute_luhn_check_digit(card_payload).unwrap()
  let sample_card = card_payload + card_chk.to_string()
  match @cnshield.parse_bank_card(sample_card) {
    Ok(c) => {
      let net = match c.network {
        @finance.UnionPay => "UnionPay (银联)"
        @finance.Visa => "Visa"
        @finance.Mastercard => "Mastercard"
        @finance.Amex => "Amex"
        @finance.Jcb => "JCB"
        @finance.Unknown => "Unknown"
      }
      println(
        "[ISO/IEC 7812] Valid Bank Card: " +
        @finance.mask_bank_card(c.normalized) +
        " | Network: " +
        net +
        " | BIN: " +
        c.bin,
      )
    }
    Err(_) => println("[ISO/IEC 7812] Unexpected error")
  }
  let amount_cents : Int64 = 1234567L
  let rmb_upper = @cnshield.rmb_to_upper(amount_cents)
  let rmb_back = @cnshield.upper_to_cents(rmb_upper).unwrap()
  println(
    "[PBOC RMB]     12345.67 CNY => " +
    rmb_upper +
    " => round-trip cents: " +
    rmb_back.to_string(),
  )
  println("")

  // ------------------------------------------------------------------
  // Demo 2: Reversible LLM / AI Agent Prompt Guardrail
  // ------------------------------------------------------------------
  print_banner(
    "2. Reversible LLM Prompt Privacy Guardrail (End-to-End Agent Flow)",
  )
  let raw_prompt = "财务复核请求：\n" +
    "申请人身份证 11010519491231002X，手机 13812345678，邮箱 finance.ops@example.cn，\n" +
    "开票企业税号 91440300708461136T，打款银联卡 " +
    sample_card +
    "，车牌 粤B·12345，\n" +
    "报销金额 12,345.67 元（" +
    rmb_upper +
    "），附调试密钥 sk-proj-demo1234567890ABCDEF9876。"
  let vault = @cnshield.new_vault(mode=@vault.ReversibleToken)
  let redacted = vault.redact(raw_prompt)
  println(
    "--- [A] Safe Redacted Prompt Sent to LLM (0 raw PII leaves device) ---",
  )
  println(redacted.redacted_text)
  println("")
  let simulated_llm_reply = "已自动核验：申请人 <CN_ID_1> 提交的企业 <CN_USCC_1> 发票与金额一致，" +
    "建议向 <BANK_CARD_1> 打款，并短信通知 <CN_PHONE_1> / 邮件抄送 <EMAIL_1>。" +
    "（检测到安全警告：请立即轮换泄露密钥 <API_KEY_1>；测试幻觉检测：<CN_ID_99>）"
  println("--- [B] Simulated LLM Reply Using Semantic Placeholders ---")
  println(simulated_llm_reply)
  println("")
  let restored = vault.restore(simulated_llm_reply)
  println("--- [C] Locally Restored Reply + Hallucinated Token Guard ---")
  println(restored.restored_text)
  println(
    "Restored tokens: " +
    restored.restored_count.to_string() +
    " | Hallucinated/unknown tokens flagged: " +
    restored.unknown_tokens.length().to_string(),
  )
  if restored.unknown_tokens.length() > 0 {
    println("  -> Flagged unknown token: " + restored.unknown_tokens[0])
  }
  println("")

  // ------------------------------------------------------------------
  // Demo 3: Structured JSON Payload Redaction
  // ------------------------------------------------------------------
  print_banner("3. Structured JSON AST Redaction (PII + Sensitive Keys)")
  let raw_json =
    #|{"employee":{"name":"李四","id_no":"11010519491231002X","phone":"13812345678"},"db":{"host":"10.16.8.24","db_password":"Prod#Password2026"},"status":"pending"}
  let json_vault = @cnshield.new_vault(mode=@vault.PartialMask)
  match json_vault.redact_json(raw_json) {
    Ok(cleaned) => println(cleaned)
    Err(err) => println("JSON error: " + err)
  }
  println("")

  // ------------------------------------------------------------------
  // Demo 4: Zero-Leak Compliance Audit Report
  // ------------------------------------------------------------------
  print_banner("4. Zero-Leak Compliance Audit Report (Markdown)")
  println(vault.audit_markdown())

  // ------------------------------------------------------------------
  // Demo 5: v0.2.0 E-Invoice, Multi-Turn Chat Guardrail, JSONL & Risk Gate
  // ------------------------------------------------------------------
  print_banner(
    "5. v0.2.0 Digitalized E-Invoice, Multi-Turn Chat & PIPL Risk Gate",
  )
  match @cnshield.parse_digital_invoice("26442000000123456789") {
    Ok(inv) =>
      println(
        "[STA E-Invoice] Valid 20-digit 数电票: " +
        @finance.mask_invoice_no(inv.normalized) +
        " | Year: " +
        inv.year.to_string() +
        " | Tax Bureau: " +
        inv.province_name,
      )
    Err(_) => println("[STA E-Invoice] Unexpected error")
  }
  let chat_vault = @cnshield.new_vault(mode=@vault.ReversibleToken)
  let chat_turns : Array[@vault.ChatMessage] = [
    {
      role: "user",
      content: "核查身份证 11010519491231002X 与税号 91440300708461136T。",
    },
    {
      role: "user",
      content: "继续核对同一人 11010519491231002X 的手机号 13812345678。",
    },
  ]
  let chat_red = chat_vault.redact_messages(chat_turns)
  let risk = chat_vault.assess_risk()
  println(
    "[Chat Guardrail] Touched turns: " +
    chat_red.touched_messages.to_string() +
    " | Total replacements: " +
    chat_red.total_replacements.to_string() +
    " | Risk Score: " +
    risk.score.to_string() +
    "/100 | Block: " +
    risk.should_block.to_string(),
  )
  let jsonl_res = @cnshield.redact_jsonl_once(
    "{\"id\":\"11010519491231002X\",\"token\":\"demo_secret_token\"}\n{\"phone\":\"13812345678\",\"ok\":true}",
  )
  println(
    "[JSONL Stream] Processed lines: " +
    jsonl_res.processed_lines.to_string() +
    " | Errors: " +
    jsonl_res.error_lines.length().to_string(),
  )
  println(jsonl_res.output)
}
