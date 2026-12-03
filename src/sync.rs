use crate::allowlist::Allowlist;
use crate::bws::{self, BwsSecretMeta};
use crate::policy::{Policy, SecretPolicy};
use serde::Serialize;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const DEFAULT_ALLOWLIST: &str = include_str!("../config/allowlist.example.toml");

pub fn default_policy_path() -> String {
  env::var("CRED_BROKER_POLICY")
    .unwrap_or_else(|_| state_dir().join("policy.toml").to_string_lossy().into_owned())
}

fn state_dir() -> PathBuf {
  env::var("CRED_BROKER_STATE")
    .map(PathBuf::from)
    .unwrap_or_else(|_| {
      env::var("HOME")
        .map(|h| PathBuf::from(h).join(".config/cred-broker"))
        .unwrap_or_else(|_| PathBuf::from(".config/cred-broker"))
    })
}

#[derive(Serialize)]
struct PolicyFileOut {
  broker: crate::policy::BrokerConfig,
  secrets: HashMap<String, SecretPolicy>,
}

pub async fn run(quiet: bool) -> Result<(), Box<dyn std::error::Error>> {
  if env::var("SUDO_UID").is_ok() {
    return Err(
      "cred-broker init must not run under sudo (pass/gpg are per-user). Use: cred-broker init"
        .into(),
    );
  }

  if !quiet {
    tracing_subscriber::fmt()
      .with_env_filter(tracing_subscriber::EnvFilter::new("warn"))
      .init();
  }

  let allowlist_path = resolve_allowlist_path()?;
  let policy_path = resolve_policy_path();

  let allowlist = Allowlist::load(&allowlist_path)?;
  let list = bws::secret_list(&allowlist.broker)
    .await
    .map_err(|e| format!("sync: {e}"))?;

  let policy = build_policy(&allowlist, &list)?;
  write_policy(&policy_path, &policy)?;

  if !quiet {
    eprintln!(
      "sync-policy: wrote {} ({} secrets)",
      policy_path,
      policy.secrets.len()
    );
  }

  Ok(())
}

fn build_policy(allowlist: &Allowlist, list: &[BwsSecretMeta]) -> Result<Policy, String> {
  let by_key: HashMap<&str, &BwsSecretMeta> = list.iter().map(|m| (m.key.as_str(), m)).collect();

  let mut secrets = HashMap::new();
  let mut skipped: Vec<String> = Vec::new();
  for (policy_key, entry) in &allowlist.secrets {
    let bws_key = Allowlist::match_key_for(policy_key, entry);
    let Some(meta) = by_key.get(bws_key.as_str()) else {
      skipped.push(format!("{policy_key} (BWS key {bws_key:?})"));
      continue;
    };

    secrets.insert(
      policy_key.clone(),
      SecretPolicy {
        bws_id: meta.id.clone(),
        bws_key: Some(meta.key.clone()),
        allowed_hosts: entry.allowed_hosts.clone(),
        allowed_methods: entry.allowed_methods.clone(),
        allowed_path_prefixes: entry.allowed_path_prefixes.clone(),
        inject_headers: entry.inject_headers.clone(),
      },
    );
  }

  for s in &skipped {
    eprintln!("cred-broker init: skip {s} (no such BWS secret)");
  }

  if !allowlist.secrets.is_empty() && secrets.is_empty() {
    eprintln!(
      "cred-broker init: no matches — wrote broker-only policy; fix allowlist.toml then init again"
    );
    eprintln!("BWS secret keys:");
    for m in list {
      eprintln!("  {}", m.key);
    }
  }

  Ok(Policy {
    broker: allowlist.broker.clone(),
    secrets,
  })
}

fn resolve_allowlist_path() -> Result<String, String> {
  let path = env::var("CRED_BROKER_ALLOWLIST")
    .map(PathBuf::from)
    .unwrap_or_else(|_| state_dir().join("allowlist.toml"));
  if path.is_file() {
    if fs::OpenOptions::new().read(true).open(&path).is_err() {
      return Err(format!(
        "cannot read {} — often caused by a prior sudo init; fix: sudo chown -R $USER {}",
        path.display(),
        state_dir().display()
      ));
    }
    return Ok(path.to_string_lossy().into_owned());
  }
  materialize_allowlist(&path)?;
  Ok(path.to_string_lossy().into_owned())
}

/// Create parent dirs and seed allowlist from example file or embedded template.
fn materialize_allowlist(path: &Path) -> Result<(), String> {
  if let Some(parent) = path.parent() {
    if !parent.as_os_str().is_empty() {
      fs::create_dir_all(parent).map_err(|e| {
        format!(
          "create {}: {e} (writing under /etc may need sudo once)",
          parent.display()
        )
      })?;
    }
  }

  let example = Path::new("config/allowlist.example.toml");
  if example.is_file() {
    fs::copy(example, path).map_err(|e| format!("copy allowlist template: {e}"))?;
  } else {
    fs::write(path, DEFAULT_ALLOWLIST).map_err(|e| format!("write allowlist template: {e}"))?;
  }

  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
      .map_err(|e| format!("chmod allowlist: {e}"))?;
  }

  Ok(())
}

fn resolve_policy_path() -> String {
  default_policy_path()
}

fn write_policy(path: &str, policy: &Policy) -> Result<(), String> {
  let out = PolicyFileOut {
    broker: policy.broker.clone(),
    secrets: policy.secrets.clone(),
  };
  let text = toml::to_string_pretty(&out).map_err(|e| format!("serialize policy: {e}"))?;

  let path = Path::new(path);
  if let Some(parent) = path.parent() {
    fs::create_dir_all(parent).map_err(|e| format!("create policy dir: {e}"))?;
  }

  let tmp = path.with_extension("toml.tmp");
  fs::write(&tmp, text).map_err(|e| format!("write policy: {e}"))?;
  fs::rename(&tmp, path).map_err(|e| format!("install policy: {e}"))?;

  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
      .map_err(|e| format!("chmod policy: {e}"))?;
  }

  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::allowlist::AllowlistSecret;
  use crate::policy::BrokerConfig;

  fn sample_allowlist() -> Allowlist {
    Allowlist {
      broker: BrokerConfig {
        listen_addr: "127.0.0.1:1".into(),
        bws_binary_path: "/bin/bws".into(),
        pass_binary_path: "pass".into(),
        bws_access_pass_entry: Some("x".into()),
        request_timeout_secs: 1,
        bws_access_credential: None,
        cf_access: None,
      },
      secrets: HashMap::from([(
        "cf_dns_read".into(),
        AllowlistSecret {
          match_bws_key: Some("cloudflare-dns-read".into()),
          allowed_hosts: vec!["api.cloudflare.com".into()],
          allowed_methods: vec!["GET".into()],
          allowed_path_prefixes: vec!["/".into()],
          inject_headers: vec!["Authorization".into()],
        },
      )]),
    }
  }

  #[test]
  fn build_policy_resolves_ids() {
    let list = vec![BwsSecretMeta {
      id: "uuid-1".into(),
      key: "cloudflare-dns-read".into(),
    }];
    let policy = build_policy(&sample_allowlist(), &list).unwrap();
    assert_eq!(policy.secrets["cf_dns_read"].bws_id, "uuid-1");
    assert_eq!(
      policy.secrets["cf_dns_read"].bws_key.as_deref(),
      Some("cloudflare-dns-read")
    );
  }

  #[test]
  fn build_policy_errors_on_missing_bws_key() {
    let list = vec![];
    assert!(build_policy(&sample_allowlist(), &list).is_err());
  }
}