///|
/// Default sensitive JSON object key substrings (case-insensitive) whose string
/// values are always treated as secrets during structured JSON redaction.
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
    if lower.contains(sensitive_keys[i]) {
      return true
    }
  }
  false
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
          match v {
            String(secret_val) =>
              if !secret_val.is_empty() {
                let kind = @scanner.Custom("SECRET_FIELD")
                let replaced = self.replacement_for(kind, secret_val)
                self.all_findings.push({
                  kind,
                  value: secret_val,
                  start_char: 0,
                  end_char: secret_val.iter().count(),
                  line: 1,
                  column: 1,
                  confidence: @scanner.Heuristic,
                  risk: @scanner.Critical,
                  detail: "Sensitive JSON Key: " + k,
                })
                out.set(k, Json::string(replaced))
              } else {
                out.set(k, v)
              }
            other => out.set(k, self.redact_json_value(other, sensitive_keys))
          }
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
/// Parse a JSON document, recursively redact all string leaves and sensitive
/// object keys, and return valid formatted JSON.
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
