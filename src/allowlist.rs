use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::policy::BrokerConfig;

#[derive(Debug, Clone, Deserialize)]
pub struct AllowlistSecret {
  /// Bitwarden `bws secret list` 里的 `key` 字段；省略则与 policy 表名相同。
  #[serde(default)]
  pub match_bws_key: Option<String>,
  pub allowed_hosts: Vec<String>,
  pub allowed_methods: Vec<String>,
  pub allowed_path_prefixes: Vec<String>,
  pub inject_headers: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Allowlist {
  pub broker: BrokerConfig,
  pub secrets: HashMap<String, AllowlistSecret>,
}

#[derive(Debug, Deserialize)]
struct AllowlistFile {
  broker: BrokerConfig,
  secrets: HashMap<String, AllowlistSecret>,
}

impl Allowlist {
  pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
    let raw = fs::read_to_string(path.as_ref()).map_err(|e| {
      if e.kind() == std::io::ErrorKind::PermissionDenied {
        return format!(
          "read allowlist: permission denied on {} (try: sudo chown -R $USER {})",
          path.as_ref().display(),
          path.as_ref()
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "~/.config/cred-broker".into())
        );
      }
      format!("read allowlist: {e}")
    })?;
    let file: AllowlistFile =
      toml::from_str(&raw).map_err(|e| format!("parse allowlist: {e}"))?;
    Ok(Allowlist {
      broker: file.broker,
      secrets: file.secrets,
    })
  }

  pub fn match_key_for(policy_key: &str, entry: &AllowlistSecret) -> String {
    entry
      .match_bws_key
      .clone()
      .unwrap_or_else(|| policy_key.to_string())
  }
}