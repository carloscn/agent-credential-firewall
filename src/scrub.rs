use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use std::collections::HashMap;

const REDACTED: &str = "[REDACTED]";

pub fn scrub_body(body: &str, secrets: &[String]) -> String {
  let mut out = body.to_string();
  for secret in secrets {
    if secret.is_empty() {
      continue;
    }
    if out.contains(secret) {
      out = out.replace(secret, REDACTED);
    }
    let encoded = B64.encode(secret.as_bytes());
    if out.contains(&encoded) {
      out = out.replace(&encoded, REDACTED);
    }
  }
  out
}

pub fn scrub_headers(
  headers: &HashMap<String, String>,
  secrets: &[String],
) -> HashMap<String, String> {
  headers
    .iter()
    .map(|(k, v)| {
      let mut val = scrub_body(v, secrets);
      for secret in secrets {
        if secret.is_empty() {
          continue;
        }
        if val.contains(secret) {
          val = val.replace(secret, REDACTED);
        }
      }
      (k.clone(), val)
    })
    .collect()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn scrubs_plain_and_b64() {
    let s = "token=abc123 and b64";
    let body = scrub_body(&format!("{s} {}", B64.encode(b"abc123")), &["abc123".into()]);
    assert!(!body.contains("abc123"));
    assert!(body.contains(REDACTED));
  }
}