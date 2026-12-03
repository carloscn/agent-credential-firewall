use crate::policy::{Policy, SecretPolicy};
use crate::proxy::ProxyState;
use serde::Serialize;

/// Agent-safe view of one policy-bound secret (no values, no notes, no BWS UUID).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CatalogEntry {
  /// Equals `policy_key`. The Bitwarden UUID is never shown to agents.
  pub id: String,
  /// Bitwarden Secret **key** (name) recorded by `cred-broker init`; otherwise equals `policy_key`.
  pub key: String,
  /// Name used in `{{bws:<policy_key>}}` placeholders.
  pub policy_key: String,
  pub placeholder: String,
  pub allowed_hosts: Vec<String>,
  pub allowed_methods: Vec<String>,
  pub allowed_path_prefixes: Vec<String>,
  pub inject_headers: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct CatalogResponse {
  pub secrets: Vec<CatalogEntry>,
}

/// Built from the loaded `policy.toml` alone. It deliberately does not call
/// `bws`: `bws secret list` (2.x) returns every secret's value, so an
/// agent-triggered `/catalog` must never run it.
pub fn catalog_for_agent(state: &ProxyState) -> CatalogResponse {
  catalog_from_policy(&state.policy)
}

pub fn catalog_from_policy(policy: &Policy) -> CatalogResponse {
  let mut secrets: Vec<CatalogEntry> = policy
    .secrets
    .iter()
    .map(|(policy_key, p)| entry_from_policy(policy_key, p))
    .collect();
  secrets.sort_by(|a, b| a.policy_key.cmp(&b.policy_key));
  CatalogResponse { secrets }
}

fn entry_from_policy(policy_key: &str, p: &SecretPolicy) -> CatalogEntry {
  CatalogEntry {
    placeholder: format!("{{{{bws:{policy_key}}}}}"),
    policy_key: policy_key.to_string(),
    id: policy_key.to_string(),
    key: p.bws_key.clone().unwrap_or_else(|| policy_key.to_string()),
    allowed_hosts: p.allowed_hosts.clone(),
    allowed_methods: p.allowed_methods.clone(),
    allowed_path_prefixes: p.allowed_path_prefixes.clone(),
    inject_headers: p.inject_headers.clone(),
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::collections::HashMap;

  fn policy(bws_key: Option<&str>) -> Policy {
    Policy {
      broker: crate::policy::BrokerConfig {
        listen_addr: "127.0.0.1:1".into(),
        // A bws that would fail loudly: /catalog must not run it at all.
        bws_binary_path: "/bin/false".into(),
        pass_binary_path: "/bin/false".into(),
        bws_access_pass_entry: None,
        request_timeout_secs: 1,
        bws_access_credential: None,
        cf_access: None,
      },
      secrets: HashMap::from([(
        "cf_dns_read".into(),
        SecretPolicy {
          bws_id: "uuid-hidden-from-json-shape".into(),
          bws_key: bws_key.map(str::to_string),
          allowed_hosts: vec!["api.cloudflare.com".into()],
          allowed_methods: vec!["GET".into()],
          allowed_path_prefixes: vec!["/client/v4/zones/".into()],
          inject_headers: vec!["Authorization".into()],
        },
      )]),
    }
  }

  #[test]
  fn catalog_has_no_values_or_uuid() {
    let json = serde_json::to_string(&catalog_from_policy(&policy(Some("cloudflare-dns-read")))).unwrap();
    assert!(!json.contains("uuid-hidden"));
    assert!(!json.contains("value"));
    assert!(json.contains("{{bws:cf_dns_read}}"));
  }

  #[test]
  fn catalog_uses_recorded_bws_key_name() {
    let cat = catalog_from_policy(&policy(Some("cloudflare-dns-read")));
    assert_eq!(cat.secrets[0].id, "cf_dns_read");
    assert_eq!(cat.secrets[0].key, "cloudflare-dns-read");
    assert_eq!(cat.secrets[0].policy_key, "cf_dns_read");
  }

  #[test]
  fn catalog_falls_back_to_policy_key_for_old_policies() {
    let cat = catalog_from_policy(&policy(None));
    assert_eq!(cat.secrets[0].key, "cf_dns_read");
  }
}
