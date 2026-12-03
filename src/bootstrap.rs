use crate::pass;
use crate::policy::BrokerConfig;
use std::env;
use zeroize::Zeroizing;

/// Load Bitwarden machine access token for one `bws` invocation.
/// Prefer `pass show` (no broker-wide env); `BWS_ACCESS_TOKEN` env is dev/smoke fallback only.
pub async fn resolve_bws_access_token(broker: &BrokerConfig) -> Result<Zeroizing<String>, String> {
  if let Some(name) = &broker.bws_access_credential {
    return read_systemd_credential(name);
  }
  if let Some(entry) = &broker.bws_access_pass_entry {
    return pass::show(&broker.pass_binary_path, entry).await.map_err(|e| {
      if env::var("SUDO_UID").is_ok() {
        return "pass unavailable under sudo: run cred-broker init as your normal user (no sudo)".into();
      }
      e
    });
  }

  env::var("BWS_ACCESS_TOKEN").map(Zeroizing::new).map_err(|_| {
    "set broker.bws_access_pass_entry in policy.toml, or BWS_ACCESS_TOKEN for local dev only".into()
  })
}

/// Read `$CREDENTIALS_DIRECTORY/<name>` (systemd `LoadCredential*`). The
/// directory is private to the service and lives in memory.
fn read_systemd_credential(name: &str) -> Result<Zeroizing<String>, String> {
  if name.is_empty() || name.contains('/') || name.starts_with('.') {
    return Err("invalid bws_access_credential name".into());
  }
  let dir = env::var("CREDENTIALS_DIRECTORY")
    .map_err(|_| "bws_access_credential is set but CREDENTIALS_DIRECTORY is not (run under systemd with LoadCredential*)".to_string())?;
  let raw = Zeroizing::new(
    std::fs::read(std::path::Path::new(&dir).join(name))
      .map_err(|e| format!("read credential {name}: {}", e.kind()))?,
  );
  let text = std::str::from_utf8(&raw).map_err(|_| "credential is not UTF-8".to_string())?;
  let token = Zeroizing::new(text.trim().to_string());
  if token.is_empty() {
    return Err("credential is empty".into());
  }
  Ok(token)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn credential_name_cannot_escape_directory() {
    assert!(read_systemd_credential("../etc/shadow").is_err());
    assert!(read_systemd_credential("").is_err());
  }
}
