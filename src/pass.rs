use std::process::Stdio;
use tokio::process::Command;

/// Read a single-line secret via `pass show` (never log output).
pub async fn show(pass_binary: &str, entry: &str) -> Result<String, String> {
  let output = Command::new(pass_binary)
    .args(["show", entry])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .output()
    .await
    .map_err(|e| format!("spawn pass: {e}"))?;

  if !output.status.success() {
    tracing::warn!(entry = %entry, "pass show failed");
    return Err("failed to read bootstrap token from pass".into());
  }

  let line = String::from_utf8_lossy(&output.stdout).trim().to_string();
  if line.is_empty() {
    return Err("pass entry empty".into());
  }
  Ok(line)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn show_missing_entry_fails() {
    let err = show("/usr/bin/false", "nonexistent-entry").await;
    assert!(err.is_err());
  }
}