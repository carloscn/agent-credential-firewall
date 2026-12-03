use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

#[derive(Debug, thiserror::Error)]
pub enum BrokerError {
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("bad gateway: {0}")]
    BadGateway(String),
}

impl IntoResponse for BrokerError {
    fn into_response(self) -> Response {
        let (status, public_msg) = match &self {
            BrokerError::BadRequest(m) => (StatusCode::BAD_REQUEST, m.clone()),
            BrokerError::Forbidden(m) => (StatusCode::FORBIDDEN, m.clone()),
            BrokerError::BadGateway(m) => (StatusCode::BAD_GATEWAY, m.clone()),
        };
        tracing::warn!(?self, "request failed");
        (
            status,
            Json(json!({ "error": public_msg })),
        )
            .into_response()
    }
}