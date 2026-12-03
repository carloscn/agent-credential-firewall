use crate::pass;
use crate::policy::BrokerConfig;
use std::env;
use zeroize::Zeroizing;

/// Load Bitwarden machine access token for one `bws` invocation.
/// Prefer `pass show` (no broker-wide env); `BWS_ACCESS_TOKEN` env is dev/smoke fallback only.
pub async fn resolve_bws_access_token(broker: &BrokerConfig) -> Result<Zeroizing<String>, String> {
  if let Some(entry) = &broker.bws_access_pass_entry {
    return pass::show(&broker.pass_binary_path, entry).await.map_err(|e| {
      if env::var("SUDO_UID").is_ok() {
        return "pass unavailable under sudo: run cred-broker init as your normal user (no sudo)".into();
      }
      e
    });
  }

  std::env::var("BWS_ACCESS_TOKEN").map(Zeroizing::new).map_err(|_| {
    "set broker.bws_access_pass_entry in policy.toml, or BWS_ACCESS_TOKEN for local dev only".into()
  })
}
