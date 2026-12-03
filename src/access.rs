//! Cloudflare Access in front of a remote broker.
//!
//! When the broker is published through a Cloudflare Tunnel, Access sits in
//! front of it and adds a signed `Cf-Access-Jwt-Assertion` header to every
//! request it lets through. The broker verifies that JWT itself (signature
//! against the team's published keys, audience = the Access application's AUD
//! tag, issuer = the team domain, expiry), so a request that reaches the
//! listener without passing Access — another process on the host, a tunnel
//! ingress mistake — is refused.

use crate::policy::CfAccessConfig;
use crate::proxy::UpstreamClient;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::Request;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

pub const JWT_HEADER: &str = "cf-access-jwt-assertion";

/// Minimum time between two key fetches triggered by an unknown `kid`.
const REFETCH_INTERVAL: Duration = Duration::from_secs(30);
/// Keys are refreshed at least this often even if every `kid` is known.
const MAX_KEY_AGE: Duration = Duration::from_secs(6 * 3600);

#[derive(Debug, Deserialize)]
struct Claims {
  #[allow(dead_code)]
  exp: u64,
  #[serde(default)]
  common_name: Option<String>,
  #[serde(default)]
  email: Option<String>,
}

/// Who Access says the caller is: a service token's client id, or a user's email.
#[derive(Debug, Clone)]
pub struct Caller(pub String);

struct KeyCache {
  keys: HashMap<String, DecodingKey>,
  fetched: Option<Instant>,
}

pub struct AccessVerifier {
  issuer: String,
  certs_url: String,
  validation: Validation,
  client: UpstreamClient,
  cache: Mutex<KeyCache>,
}

impl AccessVerifier {
  pub fn new(cfg: &CfAccessConfig, client: UpstreamClient) -> Result<Self, String> {
    let team = cfg.team_domain.trim().trim_end_matches('/');
    if team.is_empty() || team.contains("://") || team.contains('/') {
      return Err("cf_access.team_domain must be a bare host such as team.cloudflareaccess.com".into());
    }
    if cfg.aud.trim().is_empty() {
      return Err("cf_access.aud must be the Access application's AUD tag".into());
    }
    let issuer = format!("https://{team}");
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&[cfg.aud.trim()]);
    validation.set_issuer(&[issuer.as_str()]);
    validation.set_required_spec_claims(&["exp", "aud", "iss"]);
    validation.leeway = 30;
    Ok(Self {
      certs_url: format!("{issuer}/cdn-cgi/access/certs"),
      issuer,
      validation,
      client,
      cache: Mutex::new(KeyCache { keys: HashMap::new(), fetched: None }),
    })
  }

  pub fn issuer(&self) -> &str {
    &self.issuer
  }

  /// Verify one assertion. Errors are for the log; callers answer a plain 401.
  pub async fn verify(&self, token: &str) -> Result<Caller, String> {
    let header = decode_header(token).map_err(|e| format!("bad jwt header: {e}"))?;
    if header.alg != Algorithm::RS256 {
      return Err(format!("unexpected jwt alg {:?}", header.alg));
    }
    let kid = header.kid.ok_or("jwt has no kid")?;
    let key = self.key_for(&kid).await?;
    let data = decode::<Claims>(token, &key, &self.validation).map_err(|e| format!("jwt rejected: {e}"))?;
    let who = data
      .claims
      .common_name
      .or(data.claims.email)
      .unwrap_or_else(|| "unknown".into());
    Ok(Caller(who))
  }

  async fn key_for(&self, kid: &str) -> Result<DecodingKey, String> {
    let mut cache = self.cache.lock().await;
    let stale = cache.fetched.is_none_or(|t| t.elapsed() > MAX_KEY_AGE);
    let may_refetch = cache.fetched.is_none_or(|t| t.elapsed() > REFETCH_INTERVAL);
    if stale || (!cache.keys.contains_key(kid) && may_refetch) {
      match self.fetch_keys().await {
        Ok(keys) => {
          cache.keys = keys;
          cache.fetched = Some(Instant::now());
        }
        // Keep serving with the keys we have; a known kid still verifies.
        Err(e) => tracing::warn!(error = %e, "fetching Access signing keys failed"),
      }
    }
    cache.keys.get(kid).cloned().ok_or_else(|| format!("unknown jwt kid {kid}"))
  }

  async fn fetch_keys(&self) -> Result<HashMap<String, DecodingKey>, String> {
    let req = Request::get(&self.certs_url)
      .header("accept", "application/json")
      .body(Full::new(Bytes::new()))
      .map_err(|e| e.to_string())?;
    let resp = tokio::time::timeout(Duration::from_secs(10), self.client.request(req))
      .await
      .map_err(|_| "timeout".to_string())?
      .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
      return Err(format!("certs endpoint answered {}", resp.status()));
    }
    let body = resp.into_body().collect().await.map_err(|e| e.to_string())?.to_bytes();
    parse_jwks(&body)
  }
}

fn parse_jwks(body: &[u8]) -> Result<HashMap<String, DecodingKey>, String> {
  let set: JwkSet = serde_json::from_slice(body).map_err(|e| format!("bad jwks: {e}"))?;
  let mut keys = HashMap::new();
  for jwk in &set.keys {
    let Some(kid) = jwk.common.key_id.clone() else { continue };
    if let Ok(key) = DecodingKey::from_jwk(jwk) {
      keys.insert(kid, key);
    }
  }
  if keys.is_empty() {
    return Err("jwks has no usable keys".into());
  }
  Ok(keys)
}

#[cfg(test)]
mod tests {
  use super::*;
  use jsonwebtoken::{encode, EncodingKey, Header};
  use serde::Serialize;

  // Throwaway 2048-bit test key, generated for these tests only.
  const TEST_PRIV: &str = include_str!("../tests/fixtures/access-test-key.pem");
  const TEST_JWKS: &str = include_str!("../tests/fixtures/access-test-jwks.json");

  #[derive(Serialize)]
  struct TestClaims<'a> {
    aud: Vec<&'a str>,
    iss: &'a str,
    exp: u64,
    common_name: &'a str,
  }

  fn verifier() -> AccessVerifier {
    let cfg = CfAccessConfig { team_domain: "team.cloudflareaccess.com".into(), aud: "aud-tag".into() };
    let v = AccessVerifier::new(&cfg, crate::proxy::upstream_client()).unwrap();
    let keys = parse_jwks(TEST_JWKS.as_bytes()).unwrap();
    *v.cache.try_lock().unwrap() = KeyCache { keys, fetched: Some(Instant::now()) };
    v
  }

  fn token(aud: &str, iss: &str, exp_offset: i64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some("test-kid".into());
    let claims = TestClaims { aud: vec![aud], iss, exp: (now + exp_offset) as u64, common_name: "client-123.access" };
    encode(&h, &claims, &EncodingKey::from_rsa_pem(TEST_PRIV.as_bytes()).unwrap()).unwrap()
  }

  #[tokio::test]
  async fn accepts_valid_assertion() {
    let caller = verifier().verify(&token("aud-tag", "https://team.cloudflareaccess.com", 300)).await.unwrap();
    assert_eq!(caller.0, "client-123.access");
  }

  #[tokio::test]
  async fn rejects_wrong_audience_issuer_or_expired() {
    let v = verifier();
    assert!(v.verify(&token("other-app", "https://team.cloudflareaccess.com", 300)).await.is_err());
    assert!(v.verify(&token("aud-tag", "https://evil.cloudflareaccess.com", 300)).await.is_err());
    assert!(v.verify(&token("aud-tag", "https://team.cloudflareaccess.com", -600)).await.is_err());
  }

  #[tokio::test]
  async fn rejects_garbage_and_unsigned() {
    let v = verifier();
    assert!(v.verify("not-a-jwt").await.is_err());
    // alg=none style token: header {"alg":"none"} must never verify.
    assert!(v.verify("eyJhbGciOiJub25lIn0.eyJhdWQiOiJhdWQtdGFnIn0.").await.is_err());
  }

  #[test]
  fn config_must_be_bare_team_host() {
    let c = crate::proxy::upstream_client();
    let bad = CfAccessConfig { team_domain: "https://team.cloudflareaccess.com".into(), aud: "a".into() };
    assert!(AccessVerifier::new(&bad, c.clone()).is_err());
    let no_aud = CfAccessConfig { team_domain: "team.cloudflareaccess.com".into(), aud: " ".into() };
    assert!(AccessVerifier::new(&no_aud, c).is_err());
  }
}
