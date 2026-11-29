use crate::ProtocolState;
use axum::Router;

pub fn router() -> Router<ProtocolState> {
    Router::new()
}
