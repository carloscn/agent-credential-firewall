mod access;
mod allowlist;
mod bootstrap;
mod bws;
mod catalog;
mod error;
mod pass;
mod parser;
mod policy;
mod proxy;
mod scrub;
mod sync;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use proxy::{handle_proxy, new_proxy_state, ProxyRequest, ProxyResponse, ProxyState};
use std::env;
use std::net::SocketAddr;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

async fn proxy_handler(
  axum::extract::State(state): axum::extract::State<Arc<ProxyState>>,
  Json(body): Json<ProxyRequest>,
) -> Result<Json<ProxyResponse>, error::BrokerError> {
  let resp = handle_proxy(state.as_ref(), body).await?;
  Ok(Json(resp))
}

async fn catalog_handler(
  axum::extract::State(state): axum::extract::State<Arc<ProxyState>>,
) -> Json<catalog::CatalogResponse> {
  Json(catalog::catalog_for_agent(state.as_ref()))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
  let args: Vec<String> = env::args().collect();
  match args.get(1).map(String::as_str) {
    Some("init") => return sync::run(true).await,
    Some("sync-policy") => {
      let quiet = args.iter().any(|a| a == "-q" || a == "--quiet");
      return sync::run(quiet).await;
    }
    _ => {}
  }

  tracing_subscriber::fmt()
    .with_env_filter(EnvFilter::from_default_env().add_directive("cred_broker=info".parse()?))
    .init();

  let policy_path = sync::default_policy_path();
  let policy = policy::Policy::load(&policy_path).map_err(|e| {
    eprintln!("failed to load policy from {policy_path}: {e}");
    e
  })?;

  if policy.broker.bws_access_credential.is_none()
    && policy.broker.bws_access_pass_entry.is_none()
    && env::var("BWS_ACCESS_TOKEN").is_err()
  {
    eprintln!(
      "configure broker.bws_access_credential (systemd service) or broker.bws_access_pass_entry (desktop), or set BWS_ACCESS_TOKEN for local dev only"
    );
    return Err("missing bootstrap credential configuration".into());
  }

  let listen = parse_listen_addr(&policy.broker.listen_addr)?;
  let verifier = match &policy.broker.cf_access {
    Some(cfg) => Some(Arc::new(access::AccessVerifier::new(cfg, proxy::upstream_client())?)),
    None if !listen.ip().is_loopback() => {
      return Err(format!(
        "listen_addr {listen} is not loopback: configure [broker.cf_access] so every request needs a Cloudflare Access JWT"
      )
      .into());
    }
    None => None,
  };
  let state = Arc::new(new_proxy_state(policy));

  let mut app = Router::new()
    .route("/proxy", post(proxy_handler))
    .route("/catalog", get(catalog_handler))
    .with_state(state);
  if let Some(v) = &verifier {
    tracing::info!(issuer = %v.issuer(), "Cloudflare Access JWT required on every request");
    app = app.layer(middleware::from_fn_with_state(v.clone(), require_access));
  }

  tracing::info!(%listen, "cred-broker listening");

  let listener = tokio::net::TcpListener::bind(listen).await?;
  axum::serve(listener, app.into_make_service()).await?;
  Ok(())
}

/// Reject any request without a valid `Cf-Access-Jwt-Assertion`.
async fn require_access(
  State(verifier): State<Arc<access::AccessVerifier>>,
  mut req: Request,
  next: Next,
) -> Response {
  let token = req
    .headers()
    .get(access::JWT_HEADER)
    .and_then(|v| v.to_str().ok())
    .map(str::to_owned);
  let Some(token) = token else {
    tracing::warn!(path = %req.uri().path(), "request without Access JWT refused");
    return unauthorized();
  };
  match verifier.verify(&token).await {
    Ok(caller) => {
      tracing::info!(caller = %caller.0, path = %req.uri().path(), "access ok");
      req.extensions_mut().insert(caller);
      next.run(req).await
    }
    Err(e) => {
      tracing::warn!(error = %e, path = %req.uri().path(), "Access JWT refused");
      unauthorized()
    }
  }
}

fn unauthorized() -> Response {
  (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "error": "unauthorized" }))).into_response()
}

fn parse_listen_addr(listen_addr: &str) -> Result<SocketAddr, Box<dyn std::error::Error>> {
  if let Some(rest) = listen_addr.strip_prefix("unix://") {
    return Err(format!(
      "unix socket {rest} not yet implemented; use 127.0.0.1:PORT for v0.1"
    )
    .into());
  }
  listen_addr
    .parse()
    .map_err(|e: std::net::AddrParseError| e.into())
}