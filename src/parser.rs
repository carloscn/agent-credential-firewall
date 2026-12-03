use regex::Regex;
use std::sync::LazyLock;

static PLACEHOLDER: LazyLock<Regex> =
  LazyLock::new(|| Regex::new(r"\{\{bws:([a-zA-Z0-9_\-]+)\}\}").expect("regex"));

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderPlaceholder {
  pub header: String,
  pub policy_key: String,
  pub full_match: String,
}

/// Scan headers for `{{bws:<key>}}` placeholders only (v0.1: body/query injection disabled).
pub fn find_header_placeholders(
  headers: &std::collections::HashMap<String, String>,
) -> Vec<HeaderPlaceholder> {
  let mut out = Vec::new();
  for (header, value) in headers {
    for cap in PLACEHOLDER.captures_iter(value) {
      out.push(HeaderPlaceholder {
        header: header.clone(),
        policy_key: cap[1].to_string(),
        full_match: cap[0].to_string(),
      });
    }
  }
  out
}

pub fn replace_placeholder(value: &str, placeholder: &str, secret: &str) -> String {
  value.replace(placeholder, secret)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn finds_single_placeholder() {
    let mut h = std::collections::HashMap::new();
    h.insert(
      "Authorization".into(),
      "Bearer {{bws:cf_dns_read}}".into(),
    );
    let found = find_header_placeholders(&h);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].policy_key, "cf_dns_read");
  }
}