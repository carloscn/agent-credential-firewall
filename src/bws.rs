use crate::bootstrap;
use crate::policy::BrokerConfig;
use serde::Deserialize;
use std::process::Stdio;
use tokio::process::Command;

#[derive(Debug, Clone, Deserialize)]
pub struct BwsSecretMeta {
  pub id: String,
  pub key: String,
}

#[derive(Debug, Deserialize)]
struct BwsSecretOut {
  value: String,
}

/// List secrets (id + key name only). Bootstrap token resolved via pass on each call.
pub async fn secret_list(broker: &BrokerConfig) -> Result<Vec<BwsSecretMeta>, String> {
  let bws_access_token = bootstrap::resolve_bws_access_token(broker).await?;
  secret_list_with_token(&broker.bws_binary_path, &bws_access_token).await
}

async fn secret_list_with_token(
  bws_binary: &str,
  bws_access_token: &str,
) -> Result<Vec<BwsSecretMeta>, String> {
  let output = Command::new(bws_binary)
    .args(["secret", "list", "--output", "json"])
    .env("BWS_ACCESS_TOKEN", bws_access_token)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .output()
    .await
    .map_err(|e| format!("spawn bws: {e}"))?;

  if !output.status.success() {
    tracing::warn!(status = ?output.status, "bws secret list failed");
    return Err("failed to list secrets from bws".into());
  }

  #[derive(Deserialize)]
  struct ListRow {
    id: String,
    key: String,
    #[serde(default)]
    value: Option<serde_json::Value>,
  }

  let rows: Vec<ListRow> = serde_json::from_slice(&output.stdout)
    .map_err(|_| "invalid bws list json".to_string())?;

  for row in &rows {
    if row.value.is_some() {
      tracing::warn!("bws list unexpectedly included value field; ignoring");
    }
  }

  Ok(rows
    .into_iter()
    .map(|r| BwsSecretMeta {
      id: r.id,
      key: r.key,
    })
    .collect())
}

/// Fetch secret via bws CLI; bootstrap token from pass (or dev env) per call, only in child env.
pub async fn secret_get(broker: &BrokerConfig, bws_id: &str) -> Result<String, String> {
  let bws_access_token = bootstrap::resolve_bws_access_token(broker).await?;
  secret_get_with_token(&broker.bws_binary_path, &bws_access_token, bws_id).await
}

async fn secret_get_with_token(
  bws_binary: &str,
  bws_access_token: &str,
  bws_id: &str,
) -> Result<String, String> {
  let output = Command::new(bws_binary)
    .args(["secret", "get", bws_id, "--output", "json"])
    .env("BWS_ACCESS_TOKEN", bws_access_token)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .output()
    .await
    .map_err(|e| format!("spawn bws: {e}"))?;

  if !output.status.success() {
    tracing::warn!(
      status = ?output.status,
      "bws secret get failed"
    );
    return Err("failed to load secret from bws".into());
  }

  let parsed: BwsSecretOut = serde_json::from_slice(&output.stdout)
    .map_err(|_| "invalid bws json output".to_string())?;

  Ok(parsed.value)
}