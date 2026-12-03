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
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use url::Url;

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
  pub client: Client<HttpConnector, Full<Bytes>>,
}

fn no_redirect_client() -> Client<HttpConnector, Full<Bytes>> {
  let mut connector = HttpConnector::new();
  connector.enforce_http(false);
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
  let mut loaded: HashMap<String, String> = HashMap::new();
  for ph in &placeholders {
    loaded.entry(ph.policy_key.clone()).or_insert_with(|| "".into());
  }
  for key in loaded.keys().cloned().collect::<Vec<_>>() {
    let secret_policy = state.policy.secrets.get(&key).expect("validated");
    let value = bws::secret_get(&state.policy.broker, &secret_policy.bws_id)
    .await
    .map_err(|_| BrokerError::BadGateway("credential unavailable".into()))?;
    loaded.insert(key, value);
  }

  let secret_values: Vec<String> = loaded.values().cloned().collect();

  let mut out_headers = req.headers.clone();
  for ph in &placeholders {
    let secret = loaded.get(&ph.policy_key).expect("loaded");
    let entry = out_headers.get_mut(&ph.header).expect("header exists");
    *entry = replace_placeholder(entry, &ph.full_match, secret);
  }

  let method: Method = req
    .method
    .parse()
    .map_err(|_| BrokerError::BadRequest("invalid HTTP method".into()))?;

  let host = url
    .host_str()
    .ok_or_else(|| BrokerError::BadRequest("missing host".into()))?;
  let port = url.port_or_known_default().unwrap_or(443);

  let mut request_builder = Request::builder().method(method).uri(url.as_str());
  if let Some(headers_mut) = request_builder.headers_mut() {
    for (name, value) in &out_headers {
      let name: HeaderName = name
        .parse()
        .map_err(|_| BrokerError::BadRequest(format!("invalid header name: {name}")))?;
      let value: HeaderValue = HeaderValue::from_str(value)
        .map_err(|_| BrokerError::BadRequest(format!("invalid header value for {name}")))?;
      headers_mut.insert(name, value);
    }
    headers_mut.insert(
      hyper::header::HOST,
      HeaderValue::from_str(&format!("{host}:{port}"))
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

  let scrubbed_headers = scrub_headers(&resp_headers, &secret_values);
  let scrubbed_body = scrub_body(&body_str, &secret_values);

  // Drop secrets from this stack frame scope
  drop(loaded);
  drop(secret_values);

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