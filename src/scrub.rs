use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use std::collections::HashMap;
use zeroize::Zeroizing;

const REDACTED: &str = "[REDACTED]";

pub fn scrub_body<S: AsRef<str>>(body: &str, secrets: &[S]) -> String {
  let mut out = body.to_string();
  for secret in secrets {
    let secret = secret.as_ref();
    if secret.is_empty() {
      continue;
    }
    if out.contains(secret) {
      out = out.replace(secret, REDACTED);
    }
    let encoded = Zeroizing::new(B64.encode(secret.as_bytes()));
    if out.contains(encoded.as_str()) {
      out = out.replace(encoded.as_str(), REDACTED);
    }
  }
  out
}

pub fn scrub_headers<S: AsRef<str>>(
  headers: &HashMap<String, String>,
  secrets: &[S],
) -> HashMap<String, String> {
  headers
    .iter()
    .map(|(k, v)| (k.clone(), scrub_body(v, secrets)))
    .collect()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn scrubs_plain_and_b64() {
    let s = "token=abc123 and b64";
    let body = scrub_body(&format!("{s} {}", B64.encode(b"abc123")), &["abc123"]);
    assert!(!body.contains("abc123"));
    assert!(body.contains(REDACTED));
  }
}