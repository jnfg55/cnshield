///|
/// Aggregated compliance audit metrics with zero raw secret exposure.
#derive(Eq, Debug)
pub(all) struct AuditSummary {
  total_findings : Int32
  critical_count : Int32
  high_count : Int32
  medium_count : Int32
  verified_count : Int32
  heuristic_count : Int32
  unique_vault_tokens : Int32
}

///|
/// Compute aggregated risk and confidence counts over all recorded findings.
pub fn RedactionVault::audit_summary(self : RedactionVault) -> AuditSummary {
  let mut critical = 0
  let mut high = 0
  let mut medium = 0
  let mut verified = 0
  let mut heuristic = 0
  for i = 0; i < self.all_findings.length(); i = i + 1 {
    let f = self.all_findings[i]
    match f.risk {
      @scanner.Critical => critical = critical + 1
      @scanner.High => high = high + 1
      @scanner.Medium => medium = medium + 1
    }
    match f.confidence {
      @scanner.Verified => verified = verified + 1
      @scanner.Heuristic => heuristic = heuristic + 1
    }
  }
  {
    total_findings: self.all_findings.length(),
    critical_count: critical,
    high_count: high,
    medium_count: medium,
    verified_count: verified,
    heuristic_count: heuristic,
    unique_vault_tokens: self.entries.length(),
  }
}

///|
/// Render a zero-leak Markdown compliance audit report showing only masked
/// previews, locations, verification status, and severity breakdowns.
pub fn RedactionVault::audit_markdown(self : RedactionVault) -> String {
  let s = self.audit_summary()
  let buf = StringBuilder(capacity=512)
  buf.write_string("## CNShield Privacy Audit Report\n\n")
  buf.write_string(
    "- **Total Findings**: " + s.total_findings.to_string() + "\n",
  )
  buf.write_string(
    "- **Risk Breakdown**: CRITICAL=" +
    s.critical_count.to_string() +
    " | HIGH=" +
    s.high_count.to_string() +
    " | MEDIUM=" +
    s.medium_count.to_string() +
    "\n",
  )
  buf.write_string(
    "- **Verification**: VERIFIED=" +
    s.verified_count.to_string() +
    " | HEURISTIC=" +
    s.heuristic_count.to_string() +
    "\n",
  )
  buf.write_string(
    "- **Unique Vault Tokens**: " + s.unique_vault_tokens.to_string() + "\n\n",
  )
  if self.all_findings.length() == 0 {
    buf.write_string("_No sensitive entities detected._\n")
    return buf.to_string()
  }
  buf.write_string(
    "| # | Location | Category | Risk | Confidence | Masked Preview | Detail |\n",
  )
  buf.write_string("| :-: | :-: | :--- | :-: | :-: | :--- | :--- |\n")
  for i = 0; i < self.all_findings.length(); i = i + 1 {
    let f = self.all_findings[i]
    let preview = partial_mask(f.kind, f.value).replace_all(old="|", new="\\|")
    let detail_safe = f.detail.replace_all(old="|", new="\\|")
    buf.write_string("| ")
    buf.write_string((i + 1).to_string())
    buf.write_string(" | L")
    buf.write_string(f.line.to_string())
    buf.write_string(":C")
    buf.write_string(f.column.to_string())
    buf.write_string(" | `")
    buf.write_string(@scanner.entity_tag(f.kind))
    buf.write_string("` | ")
    buf.write_string(@scanner.risk_label(f.risk))
    buf.write_string(" | ")
    buf.write_string(@scanner.confidence_label(f.confidence))
    buf.write_string(" | `")
    buf.write_string(preview)
    buf.write_string("` | ")
    buf.write_string(detail_safe)
    buf.write_string(" |\n")
  }
  buf.to_string()
}

///|
/// Render a zero-leak structured JSON compliance audit report.
pub fn RedactionVault::audit_json(self : RedactionVault) -> String {
  let s = self.audit_summary()
  let summary_obj : Map[String, Json] = Map([])
  summary_obj.set("total_findings", Json::number(s.total_findings.to_double()))
  summary_obj.set("critical", Json::number(s.critical_count.to_double()))
  summary_obj.set("high", Json::number(s.high_count.to_double()))
  summary_obj.set("medium", Json::number(s.medium_count.to_double()))
  summary_obj.set("verified", Json::number(s.verified_count.to_double()))
  summary_obj.set("heuristic", Json::number(s.heuristic_count.to_double()))
  summary_obj.set(
    "unique_vault_tokens",
    Json::number(s.unique_vault_tokens.to_double()),
  )
  let items : Array[Json] = Array(capacity=self.all_findings.length())
  for i = 0; i < self.all_findings.length(); i = i + 1 {
    let f = self.all_findings[i]
    let item : Map[String, Json] = Map([])
    item.set("line", Json::number(f.line.to_double()))
    item.set("column", Json::number(f.column.to_double()))
    item.set("category", Json::string(@scanner.entity_tag(f.kind)))
    item.set("risk", Json::string(@scanner.risk_label(f.risk)))
    item.set(
      "confidence",
      Json::string(@scanner.confidence_label(f.confidence)),
    )
    item.set("masked_preview", Json::string(partial_mask(f.kind, f.value)))
    item.set("detail", Json::string(f.detail))
    items.push(Json::object(item))
  }
  let root : Map[String, Json] = Map([])
  root.set("summary", Json::object(summary_obj))
  root.set("findings", Json::array(items))
  Json::object(root).stringify(indent=2)
}
