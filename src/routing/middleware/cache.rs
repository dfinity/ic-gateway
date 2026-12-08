use std::sync::Arc;

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::IntoResponse,
};
use ic_bn_lib::http::cache::{Cache, CacheError, CacheStatus, KeyExtractor, KeyExtractorUriRange};
use tracing::warn;

use crate::routing::{CanisterId, RequestCtx, error_cause::ErrorCause};

/// Cache key extractor that adds the resolved canister & verification mode to the URI key.
///
/// The canister can be resolved from sources other than the URI (e.g. `Referer` header),
/// so the URI alone is not enough to identify the response.
#[derive(Clone, Debug)]
pub struct KeyExtractorCanister;

impl KeyExtractor for KeyExtractorCanister {
    type Key = ([u8; 20], Option<CanisterId>, Option<bool>);

    fn extract<T>(&self, req: &Request<T>) -> Result<Self::Key, CacheError> {
        Ok((
            KeyExtractorUriRange.extract(req)?,
            req.extensions().get::<CanisterId>().copied(),
            req.extensions().get::<Arc<RequestCtx>>().map(|x| x.verify),
        ))
    }
}

pub async fn middleware(
    State(cache): State<Arc<Cache<KeyExtractorCanister>>>,
    request: Request,
    next: Next,
) -> Result<impl IntoResponse, ErrorCause> {
    let url = request.uri().to_string();

    let response = cache
        .process_request(request, next)
        .await
        .map_err(|e| ErrorCause::Other(e.to_string()))?;

    // Log edge cases when we get entries with negative TTL (caching issues)
    if let Some(CacheStatus::Hit(v) | CacheStatus::Miss(v)) =
        response.extensions().get::<CacheStatus>()
        && *v < 0
    {
        warn!("Caching TTL is < 0: {v} (URL {url})");
    }

    Ok(response)
}
