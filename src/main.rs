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
  Json(catalog::catalog_for_agent(state.as_ref()).await)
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

  if policy.broker.bws_access_pass_entry.is_none() && env::var("BWS_ACCESS_TOKEN").is_err() {
    eprintln!(
      "configure broker.bws_access_pass_entry in policy.toml (recommended), or set BWS_ACCESS_TOKEN for local dev only"
    );
    return Err("missing bootstrap credential configuration".into());
  }

  let listen = parse_listen_addr(&policy.broker.listen_addr)?;
  let state = Arc::new(new_proxy_state(policy));

  let app = Router::new()
    .route("/proxy", post(proxy_handler))
    .route("/catalog", get(catalog_handler))
    .with_state(state);

  tracing::info!(%listen, "cred-broker listening");

  let listener = tokio::net::TcpListener::bind(listen).await?;
  axum::serve(listener, app.into_make_service()).await?;
  Ok(())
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