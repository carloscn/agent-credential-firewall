use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use url::Url;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BrokerConfig {
  pub listen_addr: String,
  pub bws_binary_path: String,
  #[serde(default = "default_pass_binary")]
  pub pass_binary_path: String,
  /// e.g. `cred-broker/bws-access-token` — Broker runs `pass show` on every `bws` call.
  pub bws_access_pass_entry: Option<String>,
  #[serde(default = "default_timeout")]
  pub request_timeout_secs: u64,
  /// systemd credential name holding the BWS access token
  /// (`LoadCredential[Encrypted]=<name>:…`); read from `$CREDENTIALS_DIRECTORY`.
  /// Takes precedence over `bws_access_pass_entry`. For service deployments.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub bws_access_credential: Option<String>,
  /// Require a valid Cloudflare Access JWT on every request. Mandatory when
  /// `listen_addr` is not a loopback address.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub cf_access: Option<CfAccessConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CfAccessConfig {
  /// e.g. `team.cloudflareaccess.com`
  pub team_domain: String,
  /// The Access application's AUD tag.
  pub aud: String,
}

fn default_timeout() -> u64 {
  30
}

fn default_pass_binary() -> String {
  "pass".into()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SecretPolicy {
  pub bws_id: String,
  /// BWS secret key (name), recorded by `cred-broker init` so `/catalog`
  /// never has to call `bws secret list`. Absent in policies written by
  /// older versions; `/catalog` then shows the policy key instead.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub bws_key: Option<String>,
  pub allowed_hosts: Vec<String>,
  pub allowed_methods: Vec<String>,
  pub allowed_path_prefixes: Vec<String>,
  pub inject_headers: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Policy {
  pub broker: BrokerConfig,
  pub secrets: HashMap<String, SecretPolicy>,
}

#[derive(Debug, Deserialize)]
struct PolicyFile {
  broker: BrokerConfig,
  secrets: HashMap<String, SecretPolicy>,
}

impl Policy {
  pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
    let raw = fs::read_to_string(path.as_ref())
      .map_err(|e| format!("read policy: {e}"))?;
    let file: PolicyFile =
      toml::from_str(&raw).map_err(|e| format!("parse policy: {e}"))?;

    Ok(Policy {
      broker: file.broker,
      secrets: file.secrets,
    })
  }

  pub fn validate_request(
    &self,
    policy_key: &str,
    method: &str,
    url: &Url,
    header_name: &str,
  ) -> Result<&SecretPolicy, String> {
    let policy = self
      .secrets
      .get(policy_key)
      .ok_or_else(|| format!("unknown policy key: {policy_key}"))?;

    if url.scheme() != "https" {
      return Err("only https URLs are allowed".into());
    }

    let host = url
      .host_str()
      .ok_or_else(|| "URL missing host".to_string())?;
    if !policy.allowed_hosts.iter().any(|h| h == host) {
      return Err(format!("host {host} not allowed for {policy_key}"));
    }

    let method_upper = method.to_uppercase();
    if !policy
      .allowed_methods
      .iter()
      .any(|m| m.to_uppercase() == method_upper)
    {
      return Err(format!("method {method_upper} not allowed for {policy_key}"));
    }

    let path = url.path();
    if !policy
      .allowed_path_prefixes
      .iter()
      .any(|p| path.starts_with(p))
    {
      return Err(format!("path {path} not allowed for {policy_key}"));
    }

    if !policy
      .inject_headers
      .iter()
      .any(|h| h.eq_ignore_ascii_case(header_name))
    {
      return Err(format!(
        "header {header_name} not allowed for injection ({policy_key})"
      ));
    }

    Ok(policy)
  }
}