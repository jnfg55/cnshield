///|
/// A single role/content message in a multi-turn LLM or AI Agent conversation.
#derive(Eq, Debug)
pub(all) struct ChatMessage {
  role : String
  content : String
}

///|
/// Result of redacting an ordered multi-turn chat transcript.
#derive(Eq, Debug)
pub(all) struct ChatBatchResult {
  messages : Array[ChatMessage]
  total_replacements : Int32
  touched_messages : Int32
}

///|
/// Result of restoring reversible placeholders across a multi-turn transcript.
#derive(Eq, Debug)
pub(all) struct ChatRestoreResult {
  messages : Array[ChatMessage]
  restored_count : Int32
  unknown_tokens : Array[String]
}

///|
/// Result of line-by-line JSONL stream redaction.
#derive(Eq, Debug)
pub(all) struct JsonlRedactResult {
  output : String
  processed_lines : Int32
  empty_lines : Int32
  /// 1-based line numbers that failed JSON parsing (preserved verbatim or skipped safely).
  error_lines : Array[Int32]
}

///|
/// Overall sensitive-data risk advisory verdict derived from accumulated findings
/// (heuristic advisory only; not a substitute for a statutory PIPL impact assessment).
#derive(Eq, Debug)
pub(all) enum ComplianceVerdict {
  Clean
  Low
  Elevated
  High
  Critical
}

///|
/// Deterministic sensitive-data risk advisory score and gateway allow/block decision.
#derive(Eq, Debug)
pub(all) struct RiskAssessment {
  /// Weighted advisory score clamped to `0..100`.
  score : Int32
  verdict : ComplianceVerdict
  should_block : Bool
  summary : AuditSummary
}

///|
/// Redact a multi-turn chat transcript while preserving identical semantic
/// placeholders across every turn in the same `RedactionVault` session.
pub fn RedactionVault::redact_messages(
  self : RedactionVault,
  messages : Array[ChatMessage],
) -> ChatBatchResult {
  let out : Array[ChatMessage] = Array(capacity=messages.length())
  let mut total_replacements = 0
  let mut touched_messages = 0
  for i = 0; i < messages.length(); i = i + 1 {
    let msg = messages[i]
    let res = self.redact(msg.content)
    if res.replaced_count > 0 {
      touched_messages = touched_messages + 1
      total_replacements = total_replacements + res.replaced_count
    }
    out.push({ role: msg.role, content: res.redacted_text, })
  }
  { messages: out, total_replacements, touched_messages, }
}

///|
/// Restore reversible placeholders across all messages in a transcript and
/// collect any hallucinated / unknown `<TAG_N>` tokens emitted by an LLM.
pub fn RedactionVault::restore_messages(
  self : RedactionVault,
  messages : Array[ChatMessage],
) -> ChatRestoreResult {
  let out : Array[ChatMessage] = Array(capacity=messages.length())
  let mut restored_count = 0
  let unknown_tokens : Array[String] = []
  for i = 0; i < messages.length(); i = i + 1 {
    let msg = messages[i]
    let res = self.restore(msg.content)
    restored_count = restored_count + res.restored_count
    for j = 0; j < res.unknown_tokens.length(); j = j + 1 {
      unknown_tokens.push(res.unknown_tokens[j])
    }
    out.push({ role: msg.role, content: res.restored_text, })
  }
  { messages: out, restored_count, unknown_tokens, }
}

///|
fn trim_ascii_whitespace(s : String) -> String {
  let cs = s.iter().collect()
  let mut start = 0
  let mut end = cs.length()
  while start < end &&
        (
          cs[start] == ' ' ||
          cs[start] == '\t' ||
          cs[start] == '\r' ||
          cs[start] == '\n'
        ) {
    start = start + 1
  }
  while end > start &&
        (
          cs[end - 1] == ' ' ||
          cs[end - 1] == '\t' ||
          cs[end - 1] == '\r' ||
          cs[end - 1] == '\n'
        ) {
    end = end - 1
  }
  if start >= end {
    ""
  } else {
    String::from_array(cs[start:end])
  }
}

///|
/// Redact a newline-delimited JSONL log or dataset stream line by line.
/// Valid JSON objects/arrays are redacted into compact single-line JSON;
/// interior blank lines are preserved (a single trailing EOF newline is not
/// double-counted as an empty line).
/// When `strict=true` (default), malformed lines are quarantined as
/// `{"_cnshield_error":"malformed_jsonl_line_quarantined","line":N}` so no
/// unparsed raw text can leak; when `strict=false`, malformed lines fall back
/// to plain-text redaction.
pub fn RedactionVault::redact_jsonl(
  self : RedactionVault,
  jsonl : String,
  sensitive_keys~ : Array[String] = default_sensitive_keys(),
  strict~ : Bool = true,
) -> JsonlRedactResult {
  let raw_lines : Array[StringView] = jsonl.split("\n").collect()
  let has_trailing_nl = raw_lines.length() > 1 &&
    raw_lines[raw_lines.length() - 1].is_empty()
  let line_count = if has_trailing_nl {
    raw_lines.length() - 1
  } else {
    raw_lines.length()
  }
  let out_lines : Array[String] = Array(capacity=line_count)
  let error_lines : Array[Int32] = []
  let mut processed_lines = 0
  let mut empty_lines = 0
  for i = 0; i < line_count; i = i + 1 {
    let line = raw_lines[i].to_owned()
    let trimmed = trim_ascii_whitespace(line)
    if trimmed.is_empty() {
      empty_lines = empty_lines + 1
      out_lines.push("")
      continue
    }
    match self.redact_json(trimmed, sensitive_keys~, indent=0) {
      Ok(compact_json) => {
        processed_lines = processed_lines + 1
        out_lines.push(compact_json)
      }
      Err(_) => {
        error_lines.push(i + 1)
        if strict {
          out_lines.push(
            "{\"_cnshield_error\":\"malformed_jsonl_line_quarantined\",\"line\":" +
            (i + 1).to_string() +
            "}",
          )
        } else {
          out_lines.push(self.redact(trimmed).redacted_text)
        }
      }
    }
  }
  let buf = StringBuilder(capacity=jsonl.length())
  for i = 0; i < out_lines.length(); i = i + 1 {
    if i > 0 {
      buf.write_char('\n')
    }
    buf.write_string(out_lines[i])
  }
  if has_trailing_nl {
    buf.write_char('\n')
  }
  { output: buf.to_string(), processed_lines, empty_lines, error_lines, }
}

///|
/// Compute a deterministic sensitive-data risk advisory score (`0..100`) and
/// gateway allow/block decision over all findings accumulated in this vault.
/// `should_block` honors both individual entity severity and the aggregate
/// verdict threshold so cumulative `Critical`/`High` verdicts never disagree
/// with gateway blocking.
pub fn RedactionVault::assess_risk(
  self : RedactionVault,
  block_at~ : @scanner.RiskLevel = @scanner.Critical,
) -> RiskAssessment {
  let s = self.audit_summary()
  let raw_score = s.critical_count * 35 + s.high_count * 18 + s.medium_count * 8
  let score = if raw_score > 100 { 100 } else { raw_score }
  let verdict = if s.total_findings == 0 {
    Clean
  } else if s.critical_count > 0 || score >= 80 {
    Critical
  } else if s.high_count > 0 || score >= 50 {
    High
  } else if score >= 20 {
    Elevated
  } else {
    Low
  }
  let should_block = match block_at {
    @scanner.Critical => s.critical_count > 0 || verdict == Critical
    @scanner.High =>
      s.critical_count > 0 ||
      s.high_count > 0 ||
      verdict == Critical ||
      verdict == High
    @scanner.Medium => s.total_findings > 0
  }
  { score, verdict, should_block, summary: s, }
}
