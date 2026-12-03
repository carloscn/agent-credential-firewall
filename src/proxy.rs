use crate::bws;
use crate::parser::{find_header_placeholders, replace_placeholder};
use crate::policy::Policy;
use crate::scrub::{scrub_body, scrub_headers};
use crate::error::BrokerError;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{HeaderName, HeaderValue};
use hyper::{Method, Request};
use hyper_util::client::legacy::Client;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Deserialize)]
pub struct ProxyRequest {
  pub method: String,
  pub url: String,
  pub headers: HashMap<String, String>,
  #[serde(default)]
  pub body: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ProxyResponse {
  pub status: u16,
  pub headers: HashMap<String, String>,
  pub body: String,
}

pub struct ProxyState {
  pub policy: Arc<Policy>,
  pub client: UpstreamClient,
}

pub type UpstreamClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// Upstream client: TLS (rustls + webpki roots) is mandatory. `https_only`
/// makes the connector refuse any `http://` URI, so a credential-bearing
/// request can never leave the broker in plaintext.
fn no_redirect_client() -> UpstreamClient {
  let connector = HttpsConnectorBuilder::new()
    .with_provider_and_webpki_roots(rustls::crypto::ring::default_provider())
    .expect("ring provider supports default TLS versions")
    .https_only()
    .enable_http1()
    .build();
  // Legacy hyper client does not follow redirects (3xx returned to caller).
  Client::builder(TokioExecutor::new()).build(connector)
}

pub fn new_proxy_state(policy: Policy) -> ProxyState {
  ProxyState {
    policy: Arc::new(policy),
    client: no_redirect_client(),
  }
}

pub async fn handle_proxy(
  state: &ProxyState,
  req: ProxyRequest,
) -> Result<ProxyResponse, BrokerError> {
  let url = Url::parse(&req.url).map_err(|_| BrokerError::BadRequest("invalid url".into()))?;

  if url.scheme() != "https" {
    return Err(BrokerError::BadRequest(
      "only https URLs are permitted".into(),
    ));
  }

  let placeholders = find_header_placeholders(&req.headers);
  if placeholders.is_empty() {
    return Err(BrokerError::BadRequest(
      "no {{bws:...}} placeholders in headers".into(),
    ));
  }

  // Reject placeholders outside allowed inject_headers for each key
  for ph in &placeholders {
    state
      .policy
      .validate_request(&ph.policy_key, &req.method, &url, &ph.header)
      .map_err(|e| {
        tracing::info!(
          policy_key = %ph.policy_key,
          url = %req.url,
          "policy denied"
        );
        BrokerError::Forbidden(e)
      })?;
  }

  // One fetch per policy key per request
  let keys: HashSet<&str> = placeholders.iter().map(|p| p.policy_key.as_str()).collect();
  let mut loaded: HashMap<String, Zeroizing<String>> = HashMap::new();
  for key in keys {
    let secret_policy = state.policy.secrets.get(key).expect("validated");
    let value = bws::secret_get(&state.policy.broker, &secret_policy.bws_id)
      .await
      .map_err(|_| BrokerError::BadGateway("credential unavailable".into()))?;
    loaded.insert(key.to_string(), value);
  }

  // Header values carrying secrets; zeroed when this guard drops. Copies made
  // inside hyper (HeaderValue, connection buffers) cannot be cleared from here.
  let mut out_headers = ZeroOnDrop(req.headers.clone());
  for ph in &placeholders {
    let secret = loaded.get(&ph.policy_key).expect("loaded");
    let entry = out_headers.0.get_mut(&ph.header).expect("header exists");
    let replaced = replace_placeholder(entry, &ph.full_match, secret);
    entry.zeroize();
    *entry = replaced;
  }

  let method: Method = req
    .method
    .parse()
    .map_err(|_| BrokerError::BadRequest("invalid HTTP method".into()))?;

  let host = url
    .host_str()
    .ok_or_else(|| BrokerError::BadRequest("missing host".into()))?;
  let host_header = match url.port() {
    Some(port) => format!("{host}:{port}"),
    None => host.to_string(),
  };

  let mut request_builder = Request::builder().method(method).uri(url.as_str());
  if let Some(headers_mut) = request_builder.headers_mut() {
    for (name, value) in &out_headers.0 {
      let name: HeaderName = name
        .parse()
        .map_err(|_| BrokerError::BadRequest(format!("invalid header name: {name}")))?;
      let value: HeaderValue = HeaderValue::from_str(value)
        .map_err(|_| BrokerError::BadRequest(format!("invalid header value for {name}")))?;
      headers_mut.insert(name, value);
    }
    headers_mut.insert(
      hyper::header::HOST,
      HeaderValue::from_str(&host_header)
        .map_err(|_| BrokerError::BadRequest("invalid host header".into()))?,
    );
  }

  let body = req.body.unwrap_or_default();
  let request = request_builder
    .body(Full::new(Bytes::from(body.clone())))
    .map_err(|_| BrokerError::BadRequest("failed to build upstream request".into()))?;

  let timeout = Duration::from_secs(state.policy.broker.request_timeout_secs);
  let response = tokio::time::timeout(timeout, state.client.request(request))
    .await
    .map_err(|_| BrokerError::BadGateway("upstream timeout".into()))?
    .map_err(|_| BrokerError::BadGateway("upstream request failed".into()))?;

  let status = response.status().as_u16();
  let resp_headers: HashMap<String, String> = response
    .headers()
    .iter()
    .filter_map(|(k, v)| {
      v.to_str()
        .ok()
        .map(|s| (k.as_str().to_lowercase(), s.to_string()))
    })
    .collect();

  let body_bytes = http_body_util::BodyExt::collect(response.into_body())
    .await
    .map_err(|_| BrokerError::BadGateway("failed to read upstream body".into()))?
    .to_bytes();
  let body_str = String::from_utf8_lossy(&body_bytes).into_owned();

  let secret_values: Vec<&str> = loaded.values().map(|v| v.as_str()).collect();
  let scrubbed_headers = scrub_headers(&resp_headers, &secret_values);
  let scrubbed_body = scrub_body(&body_str, &secret_values);
  drop(secret_values);

  // Zero secrets as soon as they are no longer needed.
  drop(out_headers);
  drop(loaded);

  tracing::info!(
    status,
    url = %req.url,
    method = %req.method,
    keys = ?placeholders.iter().map(|p| &p.policy_key).collect::<HashSet<_>>(),
    "proxy completed"
  );

  Ok(ProxyResponse {
    status,
    headers: scrubbed_headers,
    body: scrubbed_body,
  })
}
struct ZeroOnDrop(HashMap<String, String>);

impl Drop for ZeroOnDrop {
  fn drop(&mut self) {
    for v in self.0.values_mut() {
      v.zeroize();
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use tokio::io::AsyncReadExt;
  use tokio::net::TcpListener;

  fn get(uri: &str) -> Request<Full<Bytes>> {
    Request::builder()
      .uri(uri)
      .header("authorization", "Bearer canary-secret")
      .body(Full::new(Bytes::new()))
      .unwrap()
  }

  /// Regression: the upstream connection to an https URL must start with a
  /// TLS ClientHello, never a plaintext request line carrying the token.
  #[tokio::test]
  async fn https_upstream_speaks_tls_not_plaintext() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
      let (mut sock, _) = listener.accept().await.unwrap();
      let mut buf = vec![0u8; 512];
      let n = sock.read(&mut buf).await.unwrap();
      buf.truncate(n);
      buf
    });

    let client = no_redirect_client();
    // Handshake fails (no TLS server); only the first bytes matter.
    let _ = tokio::time::timeout(
      Duration::from_secs(5),
      client.request(get(&format!("https://localhost:{port}/"))),
    )
    .await;

    let first = server.await.unwrap();
    assert!(!first.is_empty(), "no bytes sent upstream");
    assert_eq!(first[0], 0x16, "expected TLS handshake record, got {first:?}");
    let text = String::from_utf8_lossy(&first);
    assert!(!text.contains("canary-secret"));
    assert!(!text.contains("GET "));
  }

  #[tokio::test]
  async fn plain_http_uri_is_refused_by_connector() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = no_redirect_client();
    let res = client.request(get(&format!("http://127.0.0.1:{port}/"))).await;
    assert!(res.is_err(), "http:// must not be sent");
    let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
    assert!(accepted.is_err(), "connector opened a plaintext connection");
  }
}
