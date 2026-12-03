use std::process::Stdio;
use tokio::process::Command;
use zeroize::{Zeroize, Zeroizing};

/// Read a single-line secret via `pass show` (never log output).
pub async fn show(pass_binary: &str, entry: &str) -> Result<Zeroizing<String>, String> {
  let mut output = Command::new(pass_binary)
    .args(["show", entry])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .output()
    .await
    .map_err(|e| format!("spawn pass: {e}"))?;

  if !output.status.success() {
    output.stdout.zeroize();
    tracing::warn!(entry = %entry, "pass show failed");
    return Err("failed to read bootstrap token from pass".into());
  }

  let line = match std::str::from_utf8(&output.stdout) {
    Ok(s) => Zeroizing::new(s.trim().to_string()),
    Err(_) => {
      output.stdout.zeroize();
      return Err("pass entry is not UTF-8".into());
    }
  };
  output.stdout.zeroize();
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