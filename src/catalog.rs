use crate::bws::{self, BwsSecretMeta};
use crate::policy::{Policy, SecretPolicy};
use crate::proxy::ProxyState;
use serde::Serialize;
use std::collections::HashMap;

/// Agent-safe view of one policy-bound secret (no values, no notes).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CatalogEntry {
  /// Bitwarden Secret ID when `bws secret list` succeeds; otherwise equals `policy_key`.
  pub id: String,
  /// Bitwarden Secret **key** (name) when known; otherwise equals `policy_key`.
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

pub fn catalog_from_policy_only(policy: &Policy) -> CatalogResponse {
  let mut secrets: Vec<CatalogEntry> = policy
    .secrets
    .iter()
    .map(|(policy_key, p)| entry_from_policy(policy_key, p, None))
    .collect();
  secrets.sort_by(|a, b| a.policy_key.cmp(&b.policy_key));
  CatalogResponse { secrets }
}

pub async fn catalog_for_agent(state: &ProxyState) -> CatalogResponse {
  match bws::secret_list(&state.policy.broker).await {
    Ok(list) => catalog_merge(&state.policy, &list),
    Err(err) => {
      tracing::warn!(%err, "bws secret list failed; serving policy-only catalog");
      catalog_from_policy_only(&state.policy)
    }
  }
}

fn catalog_merge(policy: &Policy, list: &[BwsSecretMeta]) -> CatalogResponse {
  let by_id: HashMap<&str, &BwsSecretMeta> = list.iter().map(|m| (m.id.as_str(), m)).collect();

  let mut secrets: Vec<CatalogEntry> = policy
    .secrets
    .iter()
    .map(|(policy_key, secret_policy)| {
      let meta = by_id.get(secret_policy.bws_id.as_str()).copied();
      entry_from_policy(policy_key, secret_policy, meta)
    })
    .collect();

  secrets.sort_by(|a, b| a.policy_key.cmp(&b.policy_key));
  CatalogResponse { secrets }
}

fn entry_from_policy(
  policy_key: &str,
  p: &SecretPolicy,
  meta: Option<&BwsSecretMeta>,
) -> CatalogEntry {
  let (id, key) = match meta {
    Some(m) => (m.id.clone(), m.key.clone()),
    None => (policy_key.to_string(), policy_key.to_string()),
  };
  CatalogEntry {
    placeholder: format!("{{{{bws:{policy_key}}}}}"),
    policy_key: policy_key.to_string(),
    id,
    key,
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

  #[test]
  fn policy_only_catalog_has_no_secret_values() {
    let policy = Policy {
      broker: crate::policy::BrokerConfig {
        listen_addr: "127.0.0.1:1".into(),
        bws_binary_path: "/bin/false".into(),
        pass_binary_path: "pass".into(),
        bws_access_pass_entry: None,
        request_timeout_secs: 1,
      },
      secrets: HashMap::from([(
        "cf_dns_read".into(),
        SecretPolicy {
          bws_id: "uuid-hidden-from-json-shape".into(),
          allowed_hosts: vec!["api.cloudflare.com".into()],
          allowed_methods: vec!["GET".into()],
          allowed_path_prefixes: vec!["/client/v4/zones/".into()],
          inject_headers: vec!["Authorization".into()],
        },
      )]),
    };
    let json = serde_json::to_string(&catalog_from_policy_only(&policy)).unwrap();
    assert!(!json.contains("uuid-hidden"));
    assert!(!json.contains("value"));
    assert!(json.contains("cf_dns_read"));
    assert!(json.contains("{{bws:cf_dns_read}}"));
  }

  #[test]
  fn merge_uses_bws_id_and_key_name_only() {
    let policy = Policy {
      broker: crate::policy::BrokerConfig {
        listen_addr: "127.0.0.1:1".into(),
        bws_binary_path: "/bin/false".into(),
        pass_binary_path: "pass".into(),
        bws_access_pass_entry: None,
        request_timeout_secs: 1,
      },
      secrets: HashMap::from([(
        "cf_dns_read".into(),
        SecretPolicy {
          bws_id: "bws-uuid-1".into(),
          allowed_hosts: vec!["api.cloudflare.com".into()],
          allowed_methods: vec!["GET".into()],
          allowed_path_prefixes: vec!["/".into()],
          inject_headers: vec!["Authorization".into()],
        },
      )]),
    };
    let list = vec![BwsSecretMeta {
      id: "bws-uuid-1".into(),
      key: "cloudflare-dns-read".into(),
    }];
    let cat = catalog_merge(&policy, &list);
    assert_eq!(cat.secrets[0].id, "bws-uuid-1");
    assert_eq!(cat.secrets[0].key, "cloudflare-dns-read");
    assert_eq!(cat.secrets[0].policy_key, "cf_dns_read");
    let json = serde_json::to_string(&cat).unwrap();
    assert!(!json.contains("cloudflare-dns-read-token"));
    assert!(!json.contains("\"value\""));
  }
}