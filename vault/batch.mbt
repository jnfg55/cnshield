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
/// Overall PIPL / data-protection severity verdict derived from accumulated findings.
#derive(Eq, Debug)
pub(all) enum ComplianceVerdict {
  Clean
  Low
  Elevated
  High
  Critical
}

///|
/// Deterministic compliance risk score and gateway allow/block decision.
#derive(Eq, Debug)
pub(all) struct RiskAssessment {
  /// Weighted score clamped to `0..100`.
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
/// blank lines are preserved and malformed lines are redacted as plain text
/// while recording their 1-based line numbers in `error_lines`.
pub fn RedactionVault::redact_jsonl(
  self : RedactionVault,
  jsonl : String,
  sensitive_keys~ : Array[String] = default_sensitive_keys(),
) -> JsonlRedactResult {
  let raw_lines : Array[StringView] = jsonl.split("\n").collect()
  let out_lines : Array[String] = Array(capacity=raw_lines.length())
  let error_lines : Array[Int32] = []
  let mut processed_lines = 0
  let mut empty_lines = 0
  for i = 0; i < raw_lines.length(); i = i + 1 {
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
        // Fallback to plain-text redaction so raw PII still never leaks on bad lines.
        error_lines.push(i + 1)
        out_lines.push(self.redact(trimmed).redacted_text)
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
  { output: buf.to_string(), processed_lines, empty_lines, error_lines, }
}

///|
/// Compute a deterministic PIPL compliance risk score (`0..100`) and gateway
/// allow/block verdict over all findings accumulated in this vault.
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
    @scanner.Critical => s.critical_count > 0
    @scanner.High => s.critical_count > 0 || s.high_count > 0
    @scanner.Medium => s.total_findings > 0
  }
  { score, verdict, should_block, summary: s, }
}
