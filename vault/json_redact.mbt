///|
/// Default sensitive JSON object key rules (case-insensitive) whose values
/// are treated as secrets during structured JSON redaction.
pub fn default_sensitive_keys() -> Array[String] {
  [
    "password", "passwd", "secret", "token", "access_token", "refresh_token", "api_key",
    "apikey", "private_key", "authorization", "cookie", "cvv",
  ]
}

///|
fn to_ascii_lower_str(s : String) -> String {
  let cs = s.iter().collect()
  let buf = StringBuilder(capacity=cs.length())
  for i = 0; i < cs.length(); i = i + 1 {
    let c = cs[i]
    if c >= 'A' && c <= 'Z' {
      buf.write_char(Int32::unsafe_to_char(c.to_int() + 32))
    } else {
      buf.write_char(c)
    }
  }
  buf.to_string()
}

///|
fn is_sensitive_key(key : String, sensitive_keys : Array[String]) -> Bool {
  let lower = to_ascii_lower_str(key)
  for i = 0; i < sensitive_keys.length(); i = i + 1 {
    let rule = to_ascii_lower_str(sensitive_keys[i])
    if rule.is_empty() {
      continue
    }
    if rule == "token" {
      // Avoid false matches on benign counters/names like token_count or tokenizer.
      if lower == "token" ||
        lower.has_suffix("_token") ||
        lower.has_suffix("-token") ||
        (lower.has_suffix("token") && !lower.contains("tokenizer")) {
        return true
      }
    } else if lower.contains(rule) {
      return true
    }
  }
  false
}

///|
fn RedactionVault::redact_sensitive_leaf(
  self : RedactionVault,
  raw_val : String,
) -> Json {
  self.reserve_existing_literals(raw_val.iter().collect())
  let kind = @scanner.Custom("SECRET_FIELD")
  let replaced = self.replacement_for(kind, raw_val)
  // Static detail only: never copy dynamic user key names into audit reports.
  self.all_findings.push({
    kind,
    value: raw_val,
    start_char: 0,
    end_char: raw_val.iter().count(),
    line: 1,
    column: 1,
    confidence: @scanner.Heuristic,
    risk: @scanner.Critical,
    detail: "Sensitive JSON Field (redacted by key policy)",
  })
  Json::string(replaced)
}

///|
fn RedactionVault::redact_sensitive_subtree(
  self : RedactionVault,
  val : Json,
) -> Json {
  match val {
    String(secret_val) =>
      if !secret_val.is_empty() {
        self.redact_sensitive_leaf(secret_val)
      } else {
        val
      }
    Number(_) | True | False => self.redact_sensitive_leaf(val.stringify())
    Array(items) => {
      let out : Array[Json] = Array(capacity=items.length())
      for i = 0; i < items.length(); i = i + 1 {
        out.push(self.redact_sensitive_subtree(items[i]))
      }
      Json::array(out)
    }
    Object(map) => {
      let out : Map[String, Json] = Map([])
      map.each(fn(k, v) { out.set(k, self.redact_sensitive_subtree(v)) })
      Json::object(out)
    }
    Null => val
  }
}

///|
fn RedactionVault::redact_json_value(
  self : RedactionVault,
  val : Json,
  sensitive_keys : Array[String],
) -> Json {
  match val {
    String(s) => Json::string(self.redact(s).redacted_text)
    Array(items) => {
      let out : Array[Json] = Array(capacity=items.length())
      for i = 0; i < items.length(); i = i + 1 {
        out.push(self.redact_json_value(items[i], sensitive_keys))
      }
      Json::array(out)
    }
    Object(map) => {
      let out : Map[String, Json] = Map([])
      map.each(fn(k, v) {
        if is_sensitive_key(k, sensitive_keys) {
          out.set(k, self.redact_sensitive_subtree(v))
        } else {
          out.set(k, self.redact_json_value(v, sensitive_keys))
        }
      })
      Json::object(out)
    }
    other => other
  }
}

///|
fn RedactionVault::restore_json_value(
  self : RedactionVault,
  val : Json,
  restored_count : Ref[Int32],
  unknown : Array[String],
) -> Json {
  match val {
    String(s) => {
      let r = self.restore_plain(s)
      restored_count.val = restored_count.val + r.restored_count
      for i = 0; i < r.unknown_tokens.length(); i = i + 1 {
        unknown.push(r.unknown_tokens[i])
      }
      Json::string(r.restored_text)
    }
    Array(items) => {
      let out : Array[Json] = Array(capacity=items.length())
      for i = 0; i < items.length(); i = i + 1 {
        out.push(self.restore_json_value(items[i], restored_count, unknown))
      }
      Json::array(out)
    }
    Object(map) => {
      let out : Map[String, Json] = Map([])
      map.each(fn(k, v) {
        out.set(k, self.restore_json_value(v, restored_count, unknown))
      })
      Json::object(out)
    }
    other => other
  }
}

///|
/// Parse a JSON document, recursively redact all string leaves and sensitive
/// object subtrees (strings, numbers, booleans, arrays, objects), and return
/// valid formatted JSON.
pub fn RedactionVault::redact_json(
  self : RedactionVault,
  json_str : String,
  sensitive_keys~ : Array[String] = default_sensitive_keys(),
  indent~ : Int32 = 2,
) -> Result[String, String] {
  let parsed : Result[Json, @json.ParseError] = Ok(@json.parse(json_str)) catch {
    e => Err(e)
  }
  match parsed {
    Ok(doc) => {
      let cleaned = self.redact_json_value(doc, sensitive_keys)
      Ok(cleaned.stringify(indent~))
    }
    Err(e) => Err("JSON parse error: " + e.to_string())
  }
}

///|
/// Parse a redacted JSON document, structurally restore `<TAG_N>` placeholders
/// inside all string leaves, and re-serialize as valid JSON (properly escaping
/// embedded quotes, backslashes, and control characters).
pub fn RedactionVault::restore_json(
  self : RedactionVault,
  json_str : String,
  indent~ : Int32 = 0,
) -> Result[RestoreResult, String] {
  let parsed : Result[Json, @json.ParseError] = Ok(@json.parse(json_str)) catch {
    e => Err(e)
  }
  match parsed {
    Ok(doc) => {
      let restored_count : Ref[Int32] = Ref(0)
      let unknown : Array[String] = []
      let restored = self.restore_json_value(doc, restored_count, unknown)
      Ok({
        restored_text: restored.stringify(indent~),
        restored_count: restored_count.val,
        unknown_tokens: unknown,
      })
    }
    Err(e) => Err("JSON parse error: " + e.to_string())
  }
}
