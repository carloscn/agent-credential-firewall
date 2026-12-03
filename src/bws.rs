use crate::bootstrap;
use crate::policy::BrokerConfig;
use serde::de::IgnoredAny;
use serde::Deserialize;
use std::process::Stdio;
use tokio::process::Command;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Deserialize)]
pub struct BwsSecretMeta {
  pub id: String,
  pub key: String,
}

#[derive(Deserialize)]
struct BwsSecretOut {
  #[serde(deserialize_with = "zeroizing_string")]
  value: Zeroizing<String>,
}

fn zeroizing_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
  String::deserialize(d).map(Zeroizing::new)
}

/// List secrets (id + key name only). Bootstrap token resolved via pass on each call.
///
/// Only `cred-broker init` calls this. `bws secret list` (2.x) prints every
/// secret's value; those are skipped unparsed and the raw output is zeroed.
/// Agent-reachable endpoints must never call it.
pub async fn secret_list(broker: &BrokerConfig) -> Result<Vec<BwsSecretMeta>, String> {
  let bws_access_token = bootstrap::resolve_bws_access_token(broker).await?;
  secret_list_with_token(&broker.bws_binary_path, &bws_access_token).await
}

async fn secret_list_with_token(
  bws_binary: &str,
  bws_access_token: &str,
) -> Result<Vec<BwsSecretMeta>, String> {
  let mut output = Command::new(bws_binary)
    .args(["secret", "list", "--output", "json"])
    .env("BWS_ACCESS_TOKEN", bws_access_token)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .output()
    .await
    .map_err(|e| format!("spawn bws: {e}"))?;

  let rows = parse_list(&output.stdout);
  output.stdout.zeroize();
  output.stderr.zeroize();

  if !output.status.success() {
    tracing::warn!(status = ?output.status, "bws secret list failed");
    return Err("failed to list secrets from bws".into());
  }
  let rows = rows?;

  let with_values = rows.iter().filter(|r| r.value.is_some()).count();
  if with_values > 0 {
    tracing::debug!(with_values, "bws secret list output carried values; skipped unparsed");
  }

  Ok(rows
    .into_iter()
    .map(|r| BwsSecretMeta {
      id: r.id,
      key: r.key,
    })
    .collect())
}

#[derive(Deserialize)]
struct ListRow {
  id: String,
  key: String,
  /// Present in bws 2.x output. `IgnoredAny` skips it without allocating a copy.
  #[serde(default)]
  value: Option<IgnoredAny>,
}

fn parse_list(stdout: &[u8]) -> Result<Vec<ListRow>, String> {
  serde_json::from_slice(stdout).map_err(|_| "invalid bws list json".to_string())
}

/// Fetch secret via bws CLI; bootstrap token from pass (or dev env) per call, only in child env.
pub async fn secret_get(broker: &BrokerConfig, bws_id: &str) -> Result<Zeroizing<String>, String> {
  let bws_access_token = bootstrap::resolve_bws_access_token(broker).await?;
  secret_get_with_token(&broker.bws_binary_path, &bws_access_token, bws_id).await
}

async fn secret_get_with_token(
  bws_binary: &str,
  bws_access_token: &str,
  bws_id: &str,
) -> Result<Zeroizing<String>, String> {
  let mut output = Command::new(bws_binary)
    .args(["secret", "get", bws_id, "--output", "json"])
    .env("BWS_ACCESS_TOKEN", bws_access_token)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .output()
    .await
    .map_err(|e| format!("spawn bws: {e}"))?;

  let parsed: Result<BwsSecretOut, _> = serde_json::from_slice(&output.stdout);
  output.stdout.zeroize();
  output.stderr.zeroize();

  if !output.status.success() {
    tracing::warn!(
      status = ?output.status,
      "bws secret get failed"
    );
    return Err("failed to load secret from bws".into());
  }

  Ok(parsed.map_err(|_| "invalid bws json output".to_string())?.value)
}
#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn list_parsing_skips_values() {
    let out = br#"[{"id":"u1","key":"k1","value":"s3cret","note":"n"},{"id":"u2","key":"k2"}]"#;
    let rows = parse_list(out).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!((rows[0].id.as_str(), rows[0].key.as_str()), ("u1", "k1"));
    assert!(rows[0].value.is_some());
    assert!(rows[1].value.is_none());
  }
}
